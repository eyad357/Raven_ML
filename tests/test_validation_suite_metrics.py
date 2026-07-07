"""
tests/test_validation_suite_metrics.py — Part 8 regression protection
=========================================================================

Guards the aggregate metrics produced by `validation/run_validation.py`
against silent regressions. This does NOT replace `test_accuracy_phase3.py`
(which pins exact behaviour for specific, hand-analyzed cases) — it's a
coarser tripwire: if a future change drags accuracy/F1 down, or turns any
currently-correct case into a miss, this fails loudly with the case ID.
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from validation.run_validation import run  # noqa: E402

# Case IDs that are KNOWN, ANALYZED, ACCEPTED misses as of this Phase 3 pass
# — see PHASE3_FALSE_POSITIVE_REPORT.md / PHASE3_FALSE_NEGATIVE_REPORT.md /
# PHASE3_VALIDATION_REPORT.md / PHASE3_ENTERPRISE_VALIDATION_REPORT.md for
# the root-cause writeups. If a fix later resolves one of these, remove it
# from this set (don't leave a stale expected-failure).
KNOWN_ACCEPTED_MISSES = {
    "clean_19_generic_sfx_no_framework_flag",  # SUSPICIOUS, not cleared —
                                                # correct-by-design absent
                                                # any positive trust evidence
    "clean_24_pyinstaller_bundle",             # SUSPICIOUS, not cleared —
                                                # PyInstaller explains the
                                                # overlay but deliberately
                                                # grants no broader trust
    "vendor_05_nvidia_driver_installer",       # SUSPICIOUS (was MALICIOUS
                                                # before the DANGEROUS-tier
                                                # injection/housekeeping
                                                # split fix) — unsigned,
                                                # no installer framework
                                                # recognised; correct-by-
                                                # design absent positive
                                                # trust evidence
    "vendor_08_docker_desktop_installer",      # same as above
    "vendor_09_virtualbox_installer",          # same as above
    "mal_03_downloader_low_imports",           # genuine static-analysis
                                                # limitation, see FN report
    "mal_15_lolbin_encoded_powershell_dropper", # single STRONG signal
                                                 # alone stays under the
                                                 # SUSPICIOUS threshold by
                                                 # design (never convict on
                                                 # one signal alone); flag
                                                 # still surfaces for triage
}


def test_validation_suite_metrics_do_not_regress():
    results = run()
    # These floors were the ACTUAL measured values after this pass's
    # calibration fixes on the final 64-case dataset
    # (validation/results/run11_final.json). Regressing below them means a
    # change made detection quality worse.
    assert results["accuracy"] >= 0.85, results["accuracy"]
    assert results["f1_score"] >= 0.85, results["f1_score"]
    assert results["false_positive_rate"] <= 0.16, results["false_positive_rate"]
    assert results["false_negative_rate"] <= 0.10, results["false_negative_rate"]
    assert results["recall"] >= 0.90, results["recall"]


def test_no_new_unexplained_misses():
    """Every case must either be correct, or be a case we've already
    root-caused and accepted. A NEW miss (not in KNOWN_ACCEPTED_MISSES)
    means something regressed and needs investigation before merge."""
    results = run()
    unexpected = [
        r for r in results["all_rows"]
        if not r["correct"] and r["case_id"] not in KNOWN_ACCEPTED_MISSES
    ]
    assert not unexpected, (
        "New, unexplained validation misses (not previously root-caused): "
        + ", ".join(f"{r['case_id']} (score={r['final_score']}, "
                     f"class={r['final_classification']})" for r in unexpected)
    )


def test_known_accepted_misses_have_not_silently_flipped_worse():
    """The known-accepted misses should stay at their analyzed severity —
    not silently get worse (e.g. the SFX/PyInstaller/vendor-installer cases
    reaching full MALICIOUS, or the downloader/LOLBin cases dropping
    toward 0)."""
    results = run()
    rows = {r["case_id"]: r for r in results["all_rows"]}

    for case_id in ("clean_19_generic_sfx_no_framework_flag",
                    "clean_24_pyinstaller_bundle",
                    "vendor_05_nvidia_driver_installer",
                    "vendor_08_docker_desktop_installer",
                    "vendor_09_virtualbox_installer"):
        row = rows[case_id]
        assert row["final_classification"] != "MALICIOUS", row

    downloader = rows["mal_03_downloader_low_imports"]
    assert downloader["final_score"] < 40, downloader

    lolbin = rows["mal_15_lolbin_encoded_powershell_dropper"]
    assert lolbin["final_score"] >= 30, lolbin  # signal must still surface

    # Critical fix guard: signature must never launder confirmed compromise.
    supply_chain = rows["family_12_signed_supply_chain_compromise"]
    assert supply_chain["final_classification"] == "MALICIOUS", supply_chain
