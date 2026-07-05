# Phase 3 — Score Calibration Report

## Methodology

Calibration in this pass followed the loop the brief specifies (PART 6):
run the engine against the validation dataset, identify every incorrect
verdict, find its root cause in the actual code (not a guess), make the
smallest change that fixes the *mechanism* (not the one test case), re-run,
repeat. Two iterations were needed:

1. **Baseline run** (`validation/results/run3_filler_fixed.json`) — the
   first internally-consistent run (see dataset-realism note below):
   1 FP, 3 FN, accuracy 88.2%, F1 85.2%.
2. **After calibration fixes** (`validation/results/run4_after_calibration.json`)
   — 1 FP (severity reduced), 1 FN, accuracy 94.1%, F1 92.9%.

No score-cap constant, hard-rule threshold, or Bayesian likelihood ratio
was changed by guesswork. Both fixes correct a *mechanism* that was
producing a wrong answer for a class of inputs, not a magic number tuned
to pass a specific case.

## Calibration fix 1 — evidence-category correlation dampening

**File:** `threat_scorer.py`, `BayesianCombiner._CATEGORY_MAP`

**Before:** `"unexplained_high_entropy_overlay": "sections"`
**After:** `"unexplained_high_entropy_overlay": "entropy"`

**Why this is a calibration fix, not a threshold tweak:** the
`BayesianCombiner`'s correlation-dampening mechanism exists precisely to
stop the same underlying evidence from being double-counted as if it were
independent (see its own docstring: *"prevents 5 correlated weak signals
from equalling 5 independent strong ones"*). Overlay entropy and whole-file
entropy are not independent measurements when the overlay is the bulk of
the file's bytes — they are two views of the same fact. Categorizing the
overlay signal under `"sections"` (alongside genuinely independent
structural evidence like suspicious section *names*) let it dodge dampening
against `very_high_entropy` / `elevated_entropy`, silently inflating any
case where both fired together. Moving it into the `"entropy"` category
restores the intended behaviour: correlated entropy evidence dampens
correlated entropy evidence, exactly as designed for the pre-existing
signals in that category.

**Effect on the validation case it fixed:**
`clean_19_generic_sfx_no_framework_flag`: 89 → 69 (MALICIOUS → SUSPICIOUS).

**Regression coverage:**
`tests/test_accuracy_phase3.py::TestOverlayEntropyCorrelationDampening`

## Calibration fix 2 — clean-profile cap blind spot for non-API evidence

**File:** `threat_scorer.py`, `AnalysisContext.is_clean_profile`

**Before:** checked `dangerous_api_count == 0`, `not has_c2_contact`
(confirmed C2 >60%), `yara_match_count == 0`, `sections.anomaly_count == 0`.

**After:** additionally checks `network.c2_likelihood <= 30.0`,
`network.dga_probability <= 65.0`, `not string_likely_obfusc`.

**Why this is a calibration fix, not a threshold tweak:** the thresholds
added (`c2_likelihood > 30`, `dga_probability > 65`) are not new numbers —
they are the *exact* thresholds `EvidenceAssembler._network_signals` /
`_string_signals` already use to decide whether `c2_active` / `c2_possible`
/ `dga_detected` / `obfuscated_strings` should fire as evidence at all. The
bug was an inconsistency: a signal could fire (contribute to
`combined_score`) and then be completely erased by a cap that didn't know
that signal existed. This fix makes "is_clean_profile" mean what its
docstring already claimed it meant — no meaningfully suspicious evidence of
*any kind*, not just API/PE evidence. It closes a structural blind spot
that specifically affected non-PE artifacts (scripts), which have no PE
imports and therefore no other way to fail the "clean" check.

**Effect on the validation cases it fixed:**
`mal_08_fileless_powershell_loader`, `mal_09_powershell_downloader_cradle`:
both moved off the 25-point cap and are now correctly flagged (previously
silently capped to BENIGN/LOW RISK despite `DGA_DETECTED` having fired).

**Regression coverage:**
`tests/test_accuracy_phase3.py::TestCleanProfileCapIncludesNetworkAndStringEvidence`

## Changes explicitly NOT made, and why

- **No change to `HARD_RULES`, hard-rule thresholds, or the Bayesian
  prior/likelihood-ratio table.** These were not implicated by any
  validation finding — every miss in this pass traced to a
  category-mapping bug or a cap blind spot, not to the core probability
  model being wrong.
- **No lowering of DGA/C2 thresholds** to catch `mal_03_downloader_low_imports`
  (see False Negative Report) — this would trade a narrow FN for a broad
  FP-risk increase across any legitimate app making a single ambiguous
  outbound connection, which the brief explicitly prohibits ("Never weaken
  detection globally," and conversely here: never broaden conviction
  criteria globally to catch one thin case).
- **No change to trust-tier caps or dampening factors** (`FRAMEWORK_TRUSTED`,
  `INSTALLER_PROFILE`, `CERT_TRUSTED`, etc.) — these were exercised by the
  validation run (13 of 20 clean cases pass through them) and produced
  correct, expected results with no evidence of miscalibration.
- **`clean_19`'s SUSPICIOUS verdict was left as-is**, not pushed down to
  BENIGN — see False Positive Report for the reasoning; forcing it to
  BENIGN would require trusting "no evidence either way" as if it were
  positive evidence of legitimacy, which is the exact anti-pattern PART 2
  warns against.

## Confidence calibration observation (not changed)

`average_confidence` across the validation set is 0.442 with a standard
deviation of 0.355 — a wide spread, which is expected given the deliberate
inclusion of both very clear-cut cases (signed installers, obvious RATs)
and deliberately ambiguous ones (`clean_19`, `mal_03`). The engine
correctly reports low confidence (10%) on `mal_03`, its hardest case,
rather than being falsely confident — this is the desired behaviour for a
confidence signal and was not something this pass needed to correct.
