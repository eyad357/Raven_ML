# Phase 3 (continued) — Engineering Change Log

Continuation of the accepted Phase 3 pass (installer-framework trust,
embedded-PE dropper detection, `FRAMEWORK_TRUSTED` tier, clean-profile
`has_embedded_pe` fix — all already in the repository and NOT touched
again in this pass). This log covers only the validation/calibration work
added in this continuation.

## New files

| File | Purpose |
|---|---|
| `validation/dataset.py` | 34-case validation dataset (20 clean-software categories, 14 malware-family categories) as structured analysis-input fixtures. See file docstring for why this is structured-input-based rather than real-binary-based (no general internet egress in this environment; see "Remaining limitations"). |
| `validation/run_validation.py` | Runs the dataset through the real `ThreatScorer.score()` + `TrustManager.apply()` code path and computes accuracy/precision/recall/F1/FPR/FNR/detection-rate/confidence metrics from actual results. `python -m validation.run_validation --json <path>` |
| `validation/__init__.py` | Package marker |
| `tests/test_validation_suite_metrics.py` | Regression protection (PART 8): fails if aggregate metrics regress below their post-calibration measured values, or if any new unexplained miss appears |
| `PHASE3_BENCHMARK_REPORT.md` | Full benchmark report (PART 7) |
| `PHASE3_FALSE_POSITIVE_REPORT.md` | Per-case FP root-cause analysis (PART 3) |
| `PHASE3_FALSE_NEGATIVE_REPORT.md` | Per-case FN root-cause analysis (PART 4) |
| `PHASE3_CALIBRATION_REPORT.md` | Calibration methodology and justification (PART 5) |
| `PHASE3_RUNTIME_VERIFICATION.md` | Real execution verification (PART 9) |
| `PHASE3_PRODUCTION_READINESS.md` | Production readiness assessment |
| `PHASE3_CHANGELOG.md` | This file |

## Modified files

### `threat_scorer.py`

1. **`BayesianCombiner._CATEGORY_MAP`** — `"unexplained_high_entropy_overlay"`
   moved from category `"sections"` to `"entropy"`. Overlay entropy and
   whole-file entropy are correlated evidence (the overlay is typically
   most of the file's bytes) and must dampen against each other the same
   way other entropy-category signals already do. See Calibration Report,
   fix 1.

2. **`AnalysisContext.is_clean_profile`** — added
   `network.c2_likelihood <= 30.0`, `network.dga_probability <= 65.0`, and
   `not string_likely_obfusc` to the existing checks
   (`dangerous_api_count == 0`, `not has_c2_contact`,
   `yara_match_count == 0`, `sections.anomaly_count == 0`,
   `not has_embedded_pe`). Closes a blind spot where the non-PE
   clean-profile score cap could silently erase real DGA/obfuscation
   evidence for script-based artifacts that have no PE imports (and
   therefore no other way to fail the "clean" check). Thresholds reused
   verbatim from `EvidenceAssembler._network_signals` /
   `_string_signals` — not new numbers. See Calibration Report, fix 2.

No other lines in `threat_scorer.py` were changed in this continuation.
`trust_manager.py` was **not modified** in this continuation (the
`FRAMEWORK_TRUSTED` tier and related wiring were already correct, per the
brief's explicit instruction not to repeat that work).

### `tests/test_accuracy_phase3.py`

Added two new test classes:
- `TestOverlayEntropyCorrelationDampening` — pins the category-map fix and
  the exact validation scenario that exposed it.
- `TestCleanProfileCapIncludesNetworkAndStringEvidence` — pins the
  `is_clean_profile` fix at both the unit level (constructing an
  `AnalysisContext` directly) and the end-to-end level (running
  `scorer.score()` on a fileless-PowerShell-loader-shaped input).

All pre-existing tests in this file were left unchanged.

## Test suite status

```
$ python -m pytest tests/ -q
171 passed in ~10s
```

164 tests from before this continuation (149 original + 15 from the
accepted Phase 3 installer/embedded-PE work) + 7 new tests added in this
continuation (4 in `test_accuracy_phase3.py`, 3 in
`test_validation_suite_metrics.py`) = 171.
Zero failures, zero warnings, zero skips.

## What was deliberately NOT touched (per explicit instruction and
engineering discipline)

- `trust_manager.py` — no changes; the `FRAMEWORK_TRUSTED` tier, installer-
  framework gating, and embedded-PE gating from the prior pass are correct
  and were validated as-is (13/20 clean cases pass through trust tiers
  correctly).
- Hard rules, Bayesian priors/likelihood ratios, trust-tier caps/dampening
  constants — no evidence from validation implicated any of these.
- Frontend, dashboard, API endpoints, API contract, report schema — not
  touched, per explicit instruction. `output_formatter.py`'s public shape
  is unchanged; the only new dict keys (`installer_framework` on
  `FileIdentity`, `has_embedded_pe`/`overlay_*` on `AnalysisContext`) were
  already added in the prior, accepted pass and are internal to the scoring
  engine — they do not appear in the API response schema.
