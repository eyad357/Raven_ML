# Phase 3 — Accuracy & Validation Audit Report

## Scope of this pass

The existing engine (v7.0–v9.0, per in-code changelog comments) is already a
mature Bayesian evidence-combination system: hard rules, a `BayesianCombiner`
with correlation dampening, per-tier trust caps, and score ceilings for
known-good / clean-profile files. A full line-by-line rewrite of ~8,000 lines
across `threat_scorer.py`, `trust_manager.py`, `pe_parser.py`,
`yara_scanner.py`, `file_analyzer.py`, `string_extractor.py`,
`ioc_extractor.py`, and `output_formatter.py` was reviewed. Rather than
re-deriving mechanisms that are already sound and well tested (149 pre-existing
tests, all passing), this pass focused on finding **concrete, verifiable
gaps** — signals computed elsewhere in the pipeline that never reached the
scorer, and one scoring-logic interaction bug those gaps exposed once wired
in. That is the audit finding with the best evidence/risk ratio for a single
pass, and it directly targets PART 2 (installer false positives) and PART 3
(dropper/polyglot false negatives) of the brief.

## Findings

### Finding 1 (FP risk) — installer-framework fingerprint computed but discarded
`file_analyzer.py::_detect_installer_type()` already scans the first 64KB of
every file for NSIS / InnoSetup / MSI / InstallShield / etc. signature bytes
and returns the result as `file_info["installer_type"]`. Neither
`threat_scorer.py`'s `ContextBuilder` nor `trust_manager.py`'s
`TrustEvaluator` ever read this field. The only installer-trust paths were:
  - `INSTALLER_PROFILE` trust tier, which requires **>50 network
    connections** with a high whitelisted ratio — unusable for the common
    case of static analysis with no captured network traffic.
  - `TRUSTED_FILENAME_PATTERNS` / `TRUSTED_PUBLISHERS` — filename- and
    vendor-string-based, exactly what PART 2 says not to rely on
    exclusively ("Do NOT hardcode filenames... build proper evidence-based
    trust").

Net effect: an unsigned, legitimately-large, high-entropy installer with a
handful of ordinary registry/process APIs (which *any* installer calls) had
no path to anything better than `UNTRUSTED`, and could reach `MALICIOUS`
(observed: score 85) purely from entropy + section + API-count signals that
are individually explainable by "this is a compressed installer."

### Finding 2 (FN risk) — embedded-PE / polyglot dropper indicator computed but discarded
`file_analyzer.py::_detect_embedded_pe()` scans non-PE files for a
structurally valid embedded MZ/PE header (a known dropper/polyglot
technique — payload hidden inside a JPG, PDF, etc.) and returns
`file_info["embedded_pe"]`. This was also never read downstream — a real
detection capability with zero false-positive cost (a legitimate JPG/PDF
essentially never contains a structurally valid PE at a correct
`e_lfanew` offset) that contributed nothing to the score.

### Finding 3 (FN risk, secondary) — overlay entropy computed but discarded
`pe_parser.py::_get_overlay()` computes overlay presence, size, and entropy
but no code path in `threat_scorer.py` referenced it. Per PART 2, overlay
presence alone must never convict (NSIS/7-Zip SFX installers legitimately
carry large overlays), so this had to be wired in carefully.

### Finding 4 (bug exposed by fixing Finding 2) — clean-profile cap blind to dropper signal
`AnalysisContext.is_clean_profile` (used to cap scores for files with no
dangerous APIs / C2 / YARA / section anomalies) did not check the new
embedded-PE indicator. Once Finding 2 was wired in, a `photo.jpg` with an
embedded PE payload scored only 25 (`BENIGN / LOW RISK`) because the
non-PE clean-profile score cap silently overrode the dropper evidence. This
would have made the new signal cosmetic. Fixed by including
`not has_embedded_pe` in `is_clean_profile` (and in the known-good score-cap
guard, defense in depth).

## Changes made

**`threat_scorer.py`**
- `FileIdentity.installer_framework: Optional[str]` — populated from
  `file_info["installer_type"]`.
- `AnalysisContext.has_embedded_pe / overlay_present / overlay_size /
  overlay_entropy` — populated from `file_info["embedded_pe"]` and
  `pe_analysis["overlay"]`.
- New `EvidenceAssembler._installer_and_overlay_signals()`:
  - `known_installer_framework` — **WEAK, benign** signal, gated on a
    plausible installer file size (≥150KB) to reduce spoofing risk. Weak by
    design: it nudges, it does not clear.
  - `embedded_pe_dropper` — **STRONG, malicious-leaning** signal, only for
    non-PE containers with a genuine embedded PE payload.
  - `unexplained_high_entropy_overlay` — **MODERATE, malicious-leaning**
    signal, only fires when overlay entropy ≥7.5, overlay size ≥50KB, **and**
    no installer-framework fingerprint explains it. Capped at MODERATE so it
    can never alone reach MALICIOUS (verified by test).
- `AnalysisContext.is_clean_profile` and the known-good score-cap guard in
  `ThreatScorer.score()` now also require `not has_embedded_pe` (Finding 4).

**`trust_manager.py`**
- New `TrustTier.FRAMEWORK_TRUSTED` (cap 40, dampening 0.70) — deliberately
  weaker than `INSTALLER_PROFILE` (cap 35) and `CERT_TRUSTED` (cap 15)
  because it rests on a single structural fingerprint rather than
  corroborated network behaviour or a cryptographic signature.
  `TrustEvaluator.evaluate()` grants it only when: installer fingerprint
  present, PE structurally valid, **no** embedded-PE indicator, file size
  ≥150KB, ≤2 dangerous-tier APIs (matching the existing `CERT_TRUSTED` /
  `INSTALLER_PROFILE` threshold), and zero YARA hits. It is evaluated after
  the `KNOWN_BAD_HASH` / `critical_api_present` gates, so it can never
  launder a genuine compromise.
- `TrustManager.apply()` now extracts `installer_type` / `embedded_pe` from
  `file_info` and passes them through.

All changes are additive (new dataclass fields have defaults, new dict keys
are read with `.get(...)` and safe fallbacks) — no existing field, endpoint,
or dashboard-facing contract was touched.

## Validation

| Case | Before | After | Why |
|---|---|---|---|
| Unsigned 45MB NSIS installer, high entropy, 2 dangerous-tier APIs (Reg/CreateProcess), no C2, no YARA | **85 / MALICIOUS** | **40 / SUSPICIOUS**, tier `FRAMEWORK_TRUSTED` | Installer fingerprint is now real evidence; still hedged as SUSPICIOUS (not cleared to BENIGN) because there's no cryptographic signature — full clearance still requires `CERT_TRUSTED`. |
| Identical profile **without** the installer fingerprint | 96 / MALICIOUS | 96 / MALICIOUS (unchanged) | Regression guard — confirms the fix isn't a generic "large file" loophole. |
| Same installer + forged C2 domains + injection-tier APIs | n/a | MALICIOUS/SUSPICIOUS preserved | Installer fingerprint never suppresses hard-rule-driving evidence. |
| `.jpg` with structurally valid embedded PE | 25 / BENIGN (flag silently discarded pre-fix) | 34 / BENIGN, flag `EMBEDDED_PE_DROPPER` visible in triage output | Signal now reaches the analyst even though a single signal alone stays under the SUSPICIOUS threshold, per "no single signal convicts alone." |
| PE with 300KB overlay at entropy 7.9, no installer fingerprint | flag absent | flag `UNEXPLAINED_HIGH_ENTROPY_OVERLAY` present, verdict stays non-MALICIOUS | New FN-relevant signal, capped at MODERATE strength. |
| Same overlay, InnoSetup fingerprint present | n/a | flag suppressed | Overlay alone (explained by installer) never fires — matches PART 2 requirement. |
| High entropy alone (7.3 / 7.6 / 7.9), unsigned alone | non-MALICIOUS (pre-existing behavior, reconfirmed) | non-MALICIOUS | Regression guard for pre-existing FP protections. |

15 new tests added in `tests/test_accuracy_phase3.py`, covering all rows
above plus negative controls (no false-flagging of clean files, no
suppression of genuine hard-rule evidence). Full suite: **164/164 passing**
(149 pre-existing + 15 new), zero regressions.

## What was deliberately not changed

- No hardcoded filename/publisher additions — the brief explicitly asks for
  evidence-based trust, and the existing filename/publisher lists were left
  as-is (they're a legitimate secondary signal, already correctly weighted
  low relative to signature/hash trust).
- No change to `HARD_RULES`, `BayesianCombiner` likelihood ratios, or
  existing score-cap constants — these were already well-calibrated
  (v7.0–v9.0 history in the file shows prior, already-justified tuning) and
  changing them without a labeled validation corpus would risk exactly the
  "tuning to pass one file" anti-pattern the brief warns against.
- No dashboard/API/contract changes, per the constraint.

## Suggested next steps (not done in this pass, flagged for follow-up)

- A labeled validation corpus (real clean installers + real malware samples)
  would let PART 6's "run repeatedly, validate, repeat" loop be done
  empirically rather than via hand-built test fixtures. This repo has no
  such corpus checked in; building one is a separate, larger effort.
- `embedded_pe_dropper` currently uses a single boolean
  (`found: True/False`) from `file_analyzer.py`. If that detector is later
  extended to report *confidence* or *offset*, the STRONG signal could be
  split into STRONG/DEFINITIVE tiers for higher-confidence cases.
