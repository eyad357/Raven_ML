# Phase 3 — False Positive Report

Generated from a real execution of `python -m validation.run_validation`
(results: `validation/results/run4_after_calibration.json`). Every number
below is copied verbatim from that run, not hand-typed.

## Summary

| Run | FP count | FP rate |
|---|---|---|
| Baseline (before Phase 3 continuation) | 1 / 20 clean cases | 5.0% |
| After calibration fix (entropy category dampening) | 1 / 20 clean cases | 5.0% |

One false positive was found and investigated. It was **not eliminated**
by threshold-tuning — it was deliberately kept as an accepted, analyzed
edge case, per the brief's explicit instruction not to tune heuristics to
pass one file. Instead, the underlying scoring defect that made it worse
than it should have been (see below) was fixed, and the case's score
improved from 89 → 69, changing its verdict from MALICIOUS to SUSPICIOUS.

## Case: `clean_19_generic_sfx_no_framework_flag`

| Field | Value |
|---|---|
| File category | Generic self-extracting installer (SFX) |
| Description | 35MB unsigned executable, 30MB high-entropy overlay, no `installer_type` fingerprint recognised (deliberately, to probe the boundary case where PART 2's installer-trust wiring has no signal to use) |
| Evidence collected | Single dangerous-tier API (`CreateFileW`), file entropy 7.7, 30MB overlay at entropy 7.9, no network activity, no YARA hits |
| Score contribution | `VERY_HIGH_ENTROPY` (STRONG), `UNEXPLAINED_HIGH_ENTROPY_OVERLAY` (MODERATE), `DANGEROUS_API_SINGLE` (WEAK) |
| YARA contribution | None (0 matches) |
| Entropy contribution | Dominant — both the file-level entropy signal and the overlay-entropy signal fired from what is fundamentally the *same* bytes (the overlay is 86% of the file) |
| Overlay contribution | See above — this is the Phase-3-added signal; its miscategorization is the root cause (see below) |
| Trust contribution | None — no signature, no installer-framework fingerprint, no filename-pattern match, no network diversity → `UNTRUSTED` tier, no dampening |
| PE contribution | Structurally valid PE, no section anomalies |
| Final classification | Before fix: **89/MALICIOUS**. After fix: **69/SUSPICIOUS** |
| **Root cause** | `BayesianCombiner._CATEGORY_MAP` placed the new `unexplained_high_entropy_overlay` signal (added earlier in Phase 3) in the `"sections"` correlation category instead of `"entropy"`. The combiner's correlation-dampening exists specifically to stop *the same underlying evidence* from being counted as two independent signals. Overlay entropy and file entropy are not independent here — the overlay literally comprises the high-entropy bytes — so they should dampen each other the same way `very_high_entropy` + `elevated_entropy` already do. Miscategorizing overlay entropy under "sections" let it count as if it were independent structural evidence (like a suspicious section name), inflating the combined score. |

### Fix applied
`unexplained_high_entropy_overlay` recategorized from `"sections"` to
`"entropy"` in `threat_scorer.py::BayesianCombiner._CATEGORY_MAP`. This is a
one-line, narrowly-scoped fix that only affects correlation dampening
between these two specific signals — it does not touch the signal's firing
condition (still requires overlay entropy ≥7.5, size ≥50KB, no installer
fingerprint), its strength (still capped at MODERATE), or any other
category's dampening behaviour.

### Why this case was NOT further tuned
After the fix, `clean_19` lands at SUSPICIOUS (69), not BENIGN. This is
correct, principled behaviour, not a remaining bug: the file genuinely has
**zero positive evidence of legitimacy** — no signature, no recognised
installer-framework fingerprint, no trusted filename pattern, and static
analysis captured no network diversity to support the (unavailable)
`INSTALLER_PROFILE` trust tier. An engine that cleared this file to BENIGN
would be trusting "large + unsigned + no installer fingerprint recognised"
as sufficient evidence of safety, which is exactly the reasoning failure
PART 2 of the brief warns against ("Do NOT hardcode filenames... trust must
always be evidence-based"). SUSPICIOUS — flagged for analyst review, not
auto-cleared and not auto-convicted — is the epistemically honest verdict
for a file with no distinguishing evidence in either direction. This is
reflected in the metrics methodology (see Benchmark Report) and in the
regression test `TestOverlayEntropyCorrelationDampening.
test_unsigned_high_entropy_overlay_installer_is_not_malicious`, which pins
"never MALICIOUS" rather than "must be BENIGN."

## No other false positives were found

All 20 clean-software cases across signed installers (Chrome/Firefox/
Adobe/Java-style), unsigned NSIS/InnoSetup/MSI installers (VS Code/Git/
Python/VLC/Wireshark-style), UPX-packed legitimate tools (7-Zip/MinGW-
style), filename-pattern-trusted tools (CMake-style), signed system/
enterprise binaries, and one deliberately-hard unsigned-portable-tool case
(Notepad++-style) all scored correctly as non-MALICIOUS. See
`validation/results/run4_after_calibration.json` → `all_rows` for the
full per-case breakdown.
