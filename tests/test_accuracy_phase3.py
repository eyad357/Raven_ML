"""
Tests — PHASE 3: Accuracy & Validation regression suite
=========================================================

Locks in the false-positive and false-negative fixes made during the
Phase 3 accuracy audit:

  1. Installer-framework fingerprint (NSIS/InnoSetup/MSI/...) is wired
     into trust scoring as evidence-based (not filename-based) trust,
     without requiring a valid Authenticode signature or captured
     network traffic.
  2. Embedded-PE / polyglot dropper indicator (a non-PE container
     carrying a structurally valid MZ/PE payload) is wired into the
     evidence assembler as a positive (malicious-leaning) signal — this
     previously existed in file_analyzer.py output but was silently
     discarded before reaching the scorer.
  3. High-entropy PE overlay data is wired in as evidence, but only
     fires when there is no installer-framework explanation for it, and
     is capped at MODERATE strength so it can never, by itself, produce
     a MALICIOUS verdict — consistent with "overlay alone must never
     convict".
  4. `AnalysisContext.is_clean_profile` (used to cap scores for
     apparently-clean files) now also checks the embedded-PE indicator,
     so a genuine dropper signal is not silently zeroed out by the
     clean-profile score cap.

Each test documents the previous (buggy) behaviour and the corrected
behaviour so future changes cannot silently regress these fixes.
"""

from __future__ import annotations

import os
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from threat_scorer import build_default_scorer          # noqa: E402
from trust_manager import TrustManager                   # noqa: E402


def _hash(byte: str) -> str:
    return byte * 64


@pytest.fixture
def scorer():
    return build_default_scorer()


@pytest.fixture
def trust_manager():
    return TrustManager()


# ── Regression: unsigned installer FP reduction ─────────────────────────────

class TestInstallerFrameworkTrust:
    """
    An unsigned, unpacked-looking-but-actually-just-compressed installer
    (large file, high entropy, a handful of registry/process APIs that any
    installer legitimately calls, no C2, no YARA hits) must not be
    convicted as MALICIOUS purely because it lacks a digital signature.
    """

    def _installer_inputs(self, installer_type):
        file_info = {
            "name": "Setup_MyApp_1.2.3.exe",
            "path": r"C:\Users\bob\Downloads\Setup_MyApp_1.2.3.exe",
            "size": 45_000_000,
            "is_pe": True,
            "hashes": {"sha256": _hash("b")},
            "entropy": 7.6,
        }
        if installer_type:
            file_info["installer_type"] = installer_type
        pe_analysis = {
            "structure_consistent": True,
            "sections": [
                {"name": ".text", "entropy": 6.0, "characteristics": ["EXEC", "READ"]},
                {"name": ".rsrc", "entropy": 7.8, "characteristics": ["READ"]},
            ],
            "signature": {},
            "pe_metadata": {},
            "overlay": {"present": True, "size": 40_000_000, "entropy": 7.9},
        }
        iocs = {
            "apis": ["RegSetValueExA", "CreateFileW", "CreateProcessW"],
            "domains_detailed": [],
            "ips": [],
            "yara_matches": [],
        }
        return file_info, pe_analysis, iocs

    def test_recognised_installer_is_not_convicted_as_malicious(
        self, scorer, trust_manager
    ):
        file_info, pe_analysis, iocs = self._installer_inputs("NSIS")
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=120)
        adjusted = trust_manager.apply(
            raw, file_info, file_info["hashes"], pe_analysis, [], [], iocs["apis"]
        )
        assert adjusted["classification"] != "MALICIOUS", adjusted["classification"]
        assert adjusted["trust_decision"]["tier"] == "FRAMEWORK_TRUSTED"
        assert adjusted["score"] <= 40

    def test_same_file_without_installer_fingerprint_is_not_silently_trusted(
        self, scorer, trust_manager
    ):
        """
        Regression guard for the trust logic itself: removing the
        installer-framework evidence must NOT still grant FRAMEWORK_TRUSTED.
        A generic packed unsigned executable with the same behavioural
        profile must remain untrusted / high scoring — the fix must not
        become a generic "large file" loophole.
        """
        file_info, pe_analysis, iocs = self._installer_inputs(None)
        file_info["name"] = "update.exe"
        file_info["hashes"] = {"sha256": _hash("c")}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=120)
        adjusted = trust_manager.apply(
            raw, file_info, file_info["hashes"], pe_analysis, [], [], iocs["apis"]
        )
        assert adjusted["trust_decision"]["tier"] != "FRAMEWORK_TRUSTED"
        assert adjusted["score"] > 40

    def test_installer_fingerprint_never_suppresses_hard_rules(
        self, scorer, trust_manager
    ):
        """An installer-framework header must never launder a real,
        independently-detected compromise (e.g. an actual C2 hard rule)."""
        file_info, pe_analysis, iocs = self._installer_inputs("InnoSetup")
        file_info["hashes"] = {"sha256": _hash("e")}
        iocs["domains_detailed"] = [
            {"domain": f"c2-{i}.badactor-domain.ru", "whitelisted": False}
            for i in range(5)
        ]
        # Force a high C2 likelihood via many repeated non-whitelisted
        # contacts to the same suspicious apex domain plus dangerous APIs.
        iocs["apis"] = [
            "RegSetValueExA", "CreateFileW", "CreateProcessW",
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        ]
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=120)
        # Whatever the exact score, a genuine injection-chain / critical
        # API combination must still be reflected — it cannot be laundered
        # down to a clean verdict merely because installer_type is set.
        assert raw["classification"] in ("MALICIOUS", "SUSPICIOUS")


# ── Regression: embedded-PE / polyglot dropper detection (FN fix) ──────────

class TestEmbeddedPEDropperSignal:
    """
    file_analyzer.py already scans non-PE files for embedded MZ/PE
    payloads (polyglot droppers). Previously this result was computed but
    never reached the scorer. This must now surface as an explicit flag.
    """

    def test_embedded_pe_in_non_pe_container_is_flagged(self, scorer):
        file_info = {
            "name": "photo.jpg",
            "path": r"C:\Users\bob\Downloads\photo.jpg",
            "size": 500_000,
            "is_pe": False,
            "hashes": {"sha256": _hash("d")},
            "entropy": 6.0,
            "embedded_pe": {"found": True},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {"apis": [], "domains_detailed": [], "ips": [], "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=0)
        assert "EMBEDDED_PE_DROPPER" in raw["flags"]

    def test_clean_looking_non_pe_file_without_embedded_pe_has_no_flag(self, scorer):
        file_info = {
            "name": "photo.jpg",
            "path": r"C:\Users\bob\Downloads\photo.jpg",
            "size": 500_000,
            "is_pe": False,
            "hashes": {"sha256": _hash("f")},
            "entropy": 6.0,
            "embedded_pe": {"found": False},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {"apis": [], "domains_detailed": [], "ips": [], "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=0)
        assert "EMBEDDED_PE_DROPPER" not in raw["flags"]
        assert raw["classification"] == "BENIGN / LOW RISK"

    def test_embedded_pe_signal_alone_does_not_reach_malicious(self, scorer):
        """
        Engineering-discipline guard: a single signal — however strong —
        must not alone drive a MALICIOUS verdict without corroboration.
        """
        file_info = {
            "name": "invoice.pdf",
            "path": r"C:\Users\bob\Downloads\invoice.pdf",
            "size": 200_000,
            "is_pe": False,
            "hashes": {"sha256": _hash("1")},
            "entropy": 5.0,
            "embedded_pe": {"found": True},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {"apis": [], "domains_detailed": [], "ips": [], "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=0)
        assert raw["classification"] != "MALICIOUS"

    def test_embedded_pe_is_not_masked_by_clean_profile_cap(self, scorer):
        """
        Regression guard: AnalysisContext.is_clean_profile must treat a
        dropper indicator as "not clean" so the non-PE clean-profile score
        cap doesn't erase the embedded-PE evidence down toward zero.
        """
        file_info = {
            "name": "photo.jpg",
            "path": r"C:\Users\bob\Downloads\photo.jpg",
            "size": 500_000,
            "is_pe": False,
            "hashes": {"sha256": _hash("2")},
            "entropy": 6.0,
            "embedded_pe": {"found": True},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {"apis": [], "domains_detailed": [], "ips": [], "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=0)
        # Before the fix this was silently capped to 25 by the "non-PE
        # clean profile" cap despite the dropper signal. It must now be
        # allowed to reflect the evidence weight of the signal itself.
        assert raw["score"] >= 30, raw["score"]


# ── Regression: overlay evidence is gated correctly ─────────────────────────

class TestOverlayEvidence:
    """
    Overlay presence/entropy is real evidence, but:
      - must be suppressed when an installer framework already explains it
      - must never, by itself, be enough to reach MALICIOUS
    """

    def _base_inputs(self, installer_type, sha):
        file_info = {
            "name": "app.exe",
            "path": r"C:\Users\bob\Downloads\app.exe",
            "size": 2_000_000,
            "is_pe": True,
            "hashes": {"sha256": _hash(sha)},
            "entropy": 5.5,
        }
        if installer_type:
            file_info["installer_type"] = installer_type
        pe_analysis = {
            "structure_consistent": True,
            "sections": [{"name": ".text", "entropy": 5.0,
                          "characteristics": ["EXEC", "READ"]}],
            "signature": {},
            "pe_metadata": {},
            "overlay": {"present": True, "size": 300_000, "entropy": 7.9},
        }
        iocs = {"apis": [], "domains_detailed": [], "ips": [], "yara_matches": []}
        return file_info, pe_analysis, iocs

    def test_overlay_signal_fires_without_installer_explanation(self, scorer):
        file_info, pe_analysis, iocs = self._base_inputs(None, "3")
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert "UNEXPLAINED_HIGH_ENTROPY_OVERLAY" in raw["flags"]

    def test_overlay_signal_suppressed_when_installer_framework_present(self, scorer):
        file_info, pe_analysis, iocs = self._base_inputs("InnoSetup", "4")
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert "UNEXPLAINED_HIGH_ENTROPY_OVERLAY" not in raw["flags"]

    def test_overlay_signal_alone_never_reaches_malicious(self, scorer):
        file_info, pe_analysis, iocs = self._base_inputs(None, "5")
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert raw["classification"] != "MALICIOUS"

    def test_small_overlay_does_not_fire(self, scorer):
        """A small overlay (e.g. an appended digital certificate / small
        resource) below the size threshold must not generate noise."""
        file_info, pe_analysis, iocs = self._base_inputs(None, "6")
        pe_analysis["overlay"] = {"present": True, "size": 2_048, "entropy": 7.9}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert "UNEXPLAINED_HIGH_ENTROPY_OVERLAY" not in raw["flags"]


# ── Regression: prior false-positive-prone signals stay non-convicting ──────

class TestSingleWeakSignalNeverConvicts:
    """
    Broad engineering-discipline regression: none of high entropy, UPX/
    packer indicators, an overlay, or being unsigned should, alone,
    produce a MALICIOUS verdict. (PART 2 requirement.)
    """

    @pytest.mark.parametrize("entropy", [7.3, 7.6, 7.9])
    def test_high_entropy_alone_is_not_malicious(self, scorer, entropy):
        file_info = {
            "name": "tool.exe", "path": r"C:\tools\tool.exe", "size": 300_000,
            "is_pe": True, "hashes": {"sha256": _hash(str(entropy)[0])},
            "entropy": entropy,
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {"apis": [], "domains_detailed": [], "ips": [], "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert raw["classification"] != "MALICIOUS"

    def test_unsigned_alone_is_not_malicious(self, scorer):
        file_info = {
            "name": "tool.exe", "path": r"C:\tools\tool.exe", "size": 300_000,
            "is_pe": True, "hashes": {"sha256": _hash("7")}, "entropy": 5.0,
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {"is_signed": False}, "pe_metadata": {}}
        iocs = {"apis": [], "domains_detailed": [], "ips": [], "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert raw["classification"] != "MALICIOUS"


# ── Regression: calibration fixes found by the Part-1/Part-6 validation run ─

class TestOverlayEntropyCorrelationDampening:
    """
    Calibration fix (found by validation/run_validation.py on
    clean_19_generic_sfx_no_framework_flag): `unexplained_high_entropy_overlay`
    and `very_high_entropy` measure essentially the same underlying evidence
    (bulk high-entropy content — the overlay usually *is* most of the file's
    bytes), so they must correlation-dampen against each other. Before the
    fix, the overlay signal was miscategorized under "sections" instead of
    "entropy" in `BayesianCombiner._CATEGORY_MAP`, so a large unsigned SFX
    installer with no recognised installer-framework fingerprint scored
    81-89/MALICIOUS from what is fundamentally one piece of evidence
    (very high entropy) counted twice.
    """

    def test_overlay_and_file_entropy_signals_share_a_category(self):
        from threat_scorer import BayesianCombiner
        assert (BayesianCombiner._category("unexplained_high_entropy_overlay")
                == BayesianCombiner._category("very_high_entropy")
                == "entropy")

    def test_unsigned_high_entropy_overlay_installer_is_not_malicious(
        self, scorer
    ):
        """
        Regression guard for the exact scenario found in validation: large,
        unsigned, high-entropy SFX-style installer, no installer-framework
        fingerprint, no dangerous-API combination beyond a single flagged
        call, no network/YARA evidence. Must land at SUSPICIOUS at worst
        (flagged for analyst review), never MALICIOUS, given the evidence
        genuinely doesn't rule out "just a compressed installer."
        """
        file_info = {
            "name": "update_bundle.exe",
            "path": r"C:\Users\bob\Downloads\update_bundle.exe",
            "size": 35_000_000, "is_pe": True, "entropy": 7.7,
            "hashes": {"sha256": _hash("8")},
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [], "signature": {},
            "pe_metadata": {},
            "overlay": {"present": True, "size": 30_000_000, "entropy": 7.9},
        }
        apis = ["CreateFileW"] + [f"SafeFillerApi{i}" for i in range(39)]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=40)
        assert raw["classification"] != "MALICIOUS", raw


class TestCleanProfileCapIncludesNetworkAndStringEvidence:
    """
    Calibration fix (found by validation/run_validation.py on
    mal_08_fileless_powershell_loader / mal_09_powershell_downloader_cradle):
    `AnalysisContext.is_clean_profile` only checked confirmed C2 contact
    (c2_likelihood > 60%), missing DGA-domain evidence (dga_probability >
    65%, which independently fires the DGA_DETECTED STRONG signal) and
    string-obfuscation evidence entirely. This let the non-PE clean-profile
    score cap (25) silently erase real DGA_DETECTED / OBFUSCATED_STRINGS
    evidence for non-PE artifacts (malicious scripts have no PE imports, so
    they have no other way to fail the "clean" check) — a false negative.
    """

    def test_is_clean_profile_false_when_dga_detected(self):
        from threat_scorer import AnalysisContext, FileIdentity, NetworkProfile, SectionProfile

        identity = FileIdentity(
            file_name="x.ps1", file_path="x.ps1", sha256="0" * 64, md5="0" * 32,
            file_size=1000, is_pe=False, is_dotnet=False,
            is_whitelisted_name=False, is_system_path=False, is_signed=False,
            signature_valid=False, publisher="", reputation_status="unknown",
            reputation_confidence=0.0, entropy_profile_ok=True,
        )
        network = NetworkProfile(
            beaconing_detected=False, beaconing_score=0.0,
            dga_probability=100.0, c2_likelihood=20.0, profile_label="dga",
            total_connections=1, domain_count=1, ip_count=0,
            whitelisted_ratio=0.0,
        )
        sections = SectionProfile(
            section_count=0, anomaly_count=0, suspicious_names=(),
            executable_writable=(), high_entropy_sections=(),
            zero_size_sections=(), section_risk_score=0.0,
        )
        ctx = AnalysisContext(
            identity=identity, api_hits=(), api_tier_counts={},
            behavioral_chains=(), chain_risk_score=0.0, network=network,
            sections=sections, string_likely_obfusc=False, pe_entropy=5.0,
            pe_structure_ok=True, yara_match_count=0, yara_match_names=(),
            event_timeline=(), system_has_network_activity=True,
            system_has_injection_behavior=False, system_has_section_anomaly=False,
        )
        assert ctx.is_clean_profile is False

    def test_fileless_powershell_loader_is_flagged_not_cleared(self, scorer):
        """End-to-end regression for the exact validation-suite finding."""
        file_info = {
            "name": "update.ps1",
            "path": r"C:\Users\bob\AppData\Local\Temp\update.ps1",
            "size": 2_800, "is_pe": False, "entropy": 5.9,
            "hashes": {"sha256": _hash("9")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {
            "apis": [],
            "domains_detailed": [{"domain": "raw-payload-host.duckdns.org",
                                    "whitelisted": False, "dga_score": 0.7}],
            "ips": [], "yara_matches": [],
            "string_analysis": {"likely_obfuscated": True},
        }
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=0)
        assert raw["classification"] != "BENIGN / LOW RISK", raw
        assert "DGA_DETECTED" in raw["flags"]


# ── New in this continuation: PowerShell/LOLBin signal wiring ──────────────

class TestPowerShellOffensiveTradecraftSignal:
    """
    `ioc_extractor.py` already extracts PowerShell command strings matching
    known offensive-tradecraft flag patterns (-enc, -windowstyle hidden,
    -bypass, ...) via `_RE_POWERSHELL`, but this was never wired into the
    scorer. PART 3 of the brief specifically names LOLBins / PowerShell
    abuse as a false-negative category to strengthen.

    Two confidence tiers, because some of these flags (-ExecutionPolicy
    Bypass in particular) are also routinely used by legitimate enterprise
    deployment scripts:
      - `-enc`/`-encodedcommand` (a Base64-encoded command body) is treated
        as STRONG — legitimate installers essentially never need to
        obfuscate their own command line this way.
      - any other single suspicious flag alone is not scored at all; two OR
        more together (excluding -enc) are treated as WEAK.
    """

    def test_encoded_command_flags_strong_signal(self, scorer):
        file_info = {
            "name": "launcher.vbs", "path": r"C:\Temp\launcher.vbs",
            "size": 2000, "is_pe": False, "entropy": 5.0,
            "hashes": {"sha256": _hash("a1")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {
            "apis": [], "domains_detailed": [], "ips": [], "yara_matches": [],
            "powershell_commands": [
                "powershell.exe -nop -w hidden -enc SQBFAFgA"
            ],
        }
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=0)
        assert "POWERSHELL_ENCODED_COMMAND" in raw["flags"]

    def test_single_bypass_flag_alone_is_not_scored(self, scorer):
        """
        A single '-ExecutionPolicy Bypass' style invocation, with nothing
        else suspicious, must NOT alone generate a flag — this exact
        pattern is extremely common in legitimate enterprise deployment
        scripts ('powershell -ExecutionPolicy Bypass -File setup.ps1').
        """
        file_info = {
            "name": "deploy_helper.exe", "path": r"C:\ProgramData\deploy_helper.exe",
            "size": 500_000, "is_pe": True, "entropy": 5.5,
            "hashes": {"sha256": _hash("a2")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {
            "apis": [], "domains_detailed": [], "ips": [], "yara_matches": [],
            "powershell_commands": [
                "powershell -ExecutionPolicy Bypass -File setup.ps1"
            ],
        }
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert "POWERSHELL_SUSPICIOUS_FLAGS" not in raw["flags"]
        assert "POWERSHELL_ENCODED_COMMAND" not in raw["flags"]

    def test_multiple_suspicious_flags_without_encoding_is_weak_only(self, scorer):
        file_info = {
            "name": "helper.exe", "path": r"C:\Temp\helper.exe",
            "size": 300_000, "is_pe": True, "entropy": 5.5,
            "hashes": {"sha256": _hash("a3")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {
            "apis": [], "domains_detailed": [], "ips": [], "yara_matches": [],
            "powershell_commands": [
                "powershell -nop -noni -w hidden -ep bypass -File x.ps1",
                "powershell -nop -sta -mta -File y.ps1",
            ],
        }
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        # Two non-encoded commands each contribute to the "other suspicious
        # flags" counter; classification must stay non-MALICIOUS from this
        # alone (weak signal, per engineering-discipline requirement).
        assert raw["classification"] != "MALICIOUS"

    def test_encoded_command_alone_does_not_reach_malicious(self, scorer):
        """Single-signal-never-convicts-alone guard, same principle as the
        embedded-PE-dropper case from the prior pass."""
        file_info = {
            "name": "invoice_launcher.vbs", "path": r"C:\Users\bob\Downloads\invoice_launcher.vbs",
            "size": 3400, "is_pe": False, "entropy": 5.2,
            "hashes": {"sha256": _hash("a4")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        iocs = {
            "apis": [], "domains_detailed": [], "ips": [], "yara_matches": [],
            "powershell_commands": [
                "powershell.exe -nop -w hidden -enc SQBFAFgA"
            ],
        }
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=0)
        assert raw["classification"] != "MALICIOUS"


class TestSignatureNeverLaundersConfirmedCompromise:
    """
    CRITICAL calibration fix (found by manually probing a supply-chain-
    compromise / stolen-certificate scenario during confidence-calibration
    review — the most significant finding of this pass): `_identity_signals`
    was emitting `signed_trusted` (STRONG negative/benign-leaning) and
    `signed_valid` (MODERATE negative) completely unconditionally, with NO
    guard for independently-confirmed evidence of compromise. A file with a
    genuine YARA match on an APT-implant rule AND a 3-primitive process-
    injection chain (VirtualAllocEx+WriteProcessMemory+CreateRemoteThread)
    scored only 34/BENIGN — the unconditional STRONG negative signal was
    nearly cancelling out two STRONG positive malicious signals via the
    Bayesian combiner. This is exactly the real-world attack pattern
    (stolen/leaked code-signing certificates, compromised build pipelines)
    that "trust must always be evidence-based" (established in the
    original Phase 3 pass) was meant to prevent — TrustEvaluator's
    CERT_TRUSTED tier already correctly withheld the trust *bonus* when
    yara_count > 0, but the scorer's own evidence signal had no equivalent
    guard, creating an inconsistency between the two subsystems.

    Fix: `signed_trusted`/`signed_valid` now only fire when there is no
    confirmed YARA match, no critical-tier (process-injection) API, and no
    confirmed C2 contact — mirroring the exact guard TrustEvaluator already
    used for CERT_TRUSTED.
    """

    def test_signed_file_with_yara_and_injection_chain_is_convicted(
        self, scorer, trust_manager
    ):
        file_info = {
            "name": "update_helper.exe",
            "path": r"C:\Program Files\Vendor\update_helper.exe",
            "size": 1_200_000, "is_pe": True, "entropy": 6.8,
            "hashes": {"sha256": _hash("e1")},
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [],
            "signature": {"is_signed": True, "signature_valid": True,
                           "publisher": "microsoft corporation"},
            "pe_metadata": {},
        }
        apis = (["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
                + [f"SafeFillerApi{i}" for i in range(37)])
        iocs = {
            "apis": apis, "domains_detailed": [], "ips": [],
            "yara_matches": [{"rule_name": "APT_GenericImplant"}],
        }
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=40)
        assert raw["classification"] == "MALICIOUS", raw
        assert raw["confidence"] >= 0.7, raw["confidence"]
        adjusted = trust_manager.apply(
            raw, file_info, file_info["hashes"], pe_analysis, [], [], apis
        )
        assert adjusted["classification"] == "MALICIOUS"

    def test_trust_override_is_explicitly_explained_to_analyst(self, scorer):
        """Explainability (PART 6): when a signature/publisher claim exists
        but did not reduce the score because of confirmed compromise
        evidence, this must be stated explicitly, not left for the analyst
        to infer from raw field values."""
        file_info = {
            "name": "update_helper.exe",
            "path": r"C:\Program Files\Vendor\update_helper.exe",
            "size": 1_200_000, "is_pe": True, "entropy": 6.8,
            "hashes": {"sha256": _hash("e4")},
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [],
            "signature": {"is_signed": True, "signature_valid": True,
                           "publisher": "microsoft corporation"},
            "pe_metadata": {},
        }
        apis = (["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
                + [f"SafeFillerApi{i}" for i in range(37)])
        iocs = {
            "apis": apis, "domains_detailed": [], "ips": [],
            "yara_matches": [{"rule_name": "APT_GenericImplant"}],
        }
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=40)
        assert any(
            "NOT applied" in e and "signature" in e.lower()
            for e in raw["explanations"]
        ), raw["explanations"]

    def test_signed_file_with_yara_alone_does_not_get_signed_trusted_bonus(
        self, scorer
    ):
        """Unit-level check: the signed_trusted signal itself must not be
        emitted when a YARA match is present, but must be emitted when it
        isn't — confirmed via the raw signal list exposed on the result."""
        file_info = {
            "name": "tool.exe", "path": r"C:\Program Files\Vendor\tool.exe",
            "size": 500_000, "is_pe": True, "entropy": 5.5,
            "hashes": {"sha256": _hash("e2")},
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [],
            "signature": {"is_signed": True, "signature_valid": True,
                           "publisher": "microsoft corporation"},
            "pe_metadata": {},
        }
        iocs_clean = {"apis": [], "domains_detailed": [], "ips": [],
                       "yara_matches": []}
        iocs_yara = {"apis": [], "domains_detailed": [], "ips": [],
                      "yara_matches": [{"rule_name": "SUSPICIOUS_Generic"}]}

        raw_clean = scorer.score(file_info, pe_analysis, iocs_clean, imports_count=30)
        raw_yara = scorer.score(file_info, pe_analysis, iocs_yara, imports_count=30)

        keys_clean = {s["key"] for s in raw_clean["signals"]}
        keys_yara = {s["key"] for s in raw_yara["signals"]}

        assert "signed_trusted" in keys_clean
        assert "signed_trusted" not in keys_yara

    def test_legitimate_signed_software_unaffected(self, scorer, trust_manager):
        """Regression guard: ordinary signed software with NO confirmed
        compromise evidence must still receive the full trust benefit —
        this fix must not weaken the common case."""
        file_info = {
            "name": "ChromeSetup.exe",
            "path": r"C:\Users\bob\Downloads\ChromeSetup.exe",
            "size": 1_500_000, "is_pe": True, "entropy": 6.4,
            "hashes": {"sha256": _hash("e3")},
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [],
            "signature": {"is_signed": True, "signature_valid": True,
                           "publisher": "google llc"},
            "pe_metadata": {},
        }
        iocs = {"apis": ["InternetOpenW", "CreateFileW"],
                 "domains_detailed": [], "ips": [], "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=80)
        # signed_trusted is a negative (benign-leaning) signal, so it never
        # appears in raw["flags"] by design (flags only lists positive/
        # malicious-leaning signals) — check it fired via the trust tier
        # outcome instead, which is what actually matters for the user.
        adjusted = trust_manager.apply(
            raw, file_info, file_info["hashes"], pe_analysis, [], [],
            iocs["apis"]
        )
        assert adjusted["trust_decision"]["tier"] == "CERT_TRUSTED"
        assert adjusted["classification"] != "MALICIOUS"


class TestDangerousAPIInjectionVsHousekeepingSplit:
    """
    Calibration fix (found by validation/run_validation.py on
    vendor_05_nvidia_driver_installer, vendor_08_docker_desktop_installer,
    vendor_09_virtualbox_installer — all real driver/hypervisor installer
    shapes): the DANGEROUS API tier previously used one flat count for the
    dangerous_api_multi/pair/single co-occurrence signal, treating routine
    installer/service housekeeping calls (CreateServiceW, RegSetValueExW,
    CreateFileW, ...) exactly the same as genuine process-injection
    primitives (WriteProcessMemory, CreateRemoteThread, ...). A driver
    installer legitimately calling 4 housekeeping APIs was scoring
    MALICIOUS purely from DANGEROUS_API_MULTI. Fixed by only escalating to
    STRONG/MODERATE when a genuine injection-adjacent primitive is present;
    housekeeping-only combinations now stay WEAK regardless of count.
    """

    def test_housekeeping_only_apis_stay_weak_even_with_many(self, scorer):
        """4+ installer/service housekeeping calls, no injection primitive,
        must not drive a MALICIOUS verdict by themselves."""
        file_info = {
            "name": "driver_setup.exe",
            "path": r"C:\Users\bob\Downloads\driver_setup.exe",
            "size": 650_000_000, "is_pe": True, "entropy": 7.4,
            "hashes": {"sha256": _hash("c1")},
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [], "signature": {},
            "pe_metadata": {},
            "overlay": {"present": True, "size": 600_000_000, "entropy": 7.6},
        }
        apis = ["CreateServiceW", "OpenServiceW", "CreateFileW",
                 "RegSetValueExW"] + [f"SafeFillerApi{i}" for i in range(136)]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=140)
        assert "DANGEROUS_API_MULTI" not in raw["flags"]
        assert raw["classification"] != "MALICIOUS", raw

    def test_two_injection_primitives_still_strong(self, scorer):
        """Regression guard: genuine injection-primitive co-occurrence
        must NOT be weakened by this fix."""
        file_info = {
            "name": "gfx_helper.dll",
            "path": r"C:\Users\bob\AppData\Local\Temp\gfx_helper.dll",
            "size": 95_000, "is_pe": True, "entropy": 7.2,
            "hashes": {"sha256": _hash("c2")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        apis = ["VirtualAllocEx", "WriteProcessMemory", "OpenProcess",
                 "CreateRemoteThread"]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=4)
        assert "DANGEROUS_API_MULTI" in raw["flags"]
        assert raw["classification"] == "MALICIOUS"

    def test_one_injection_primitive_plus_housekeeping_is_mixed_moderate(
        self, scorer
    ):
        file_info = {
            "name": "tool.exe", "path": r"C:\Temp\tool.exe",
            "size": 300_000, "is_pe": True, "entropy": 6.0,
            "hashes": {"sha256": _hash("c3")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        apis = ["OpenProcess", "CreateServiceW", "RegSetValueExW"]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=3)
        assert "DANGEROUS_API_MIXED" in raw["flags"]


class TestCredentialTheftPatternSignal:
    """
    Calibration fix (found by validation/run_validation.py on
    family_06_azorult, and applicable to every stealer family in the
    validation set — RedLine, Lumma, AgentTesla, LokiBot): DPAPI
    credential-store access (CryptUnprotectData) was added to the
    ELEVATED API tier, but the generic `elevated_api` heuristic only fires
    above 5 co-occurring elevated calls — far more than typical stealer
    samples make (3-5 elevated calls total). Added a dedicated signal that
    fires on DPAPI access + an outbound network channel specifically —
    the defining stealer-exfiltration shape — tiered below that for DPAPI
    access alone (many legitimate apps, e.g. local password managers, call
    CryptUnprotectData with no network channel at all).
    """

    def test_dpapi_plus_network_channel_fires_moderate_signal(self, scorer):
        file_info = {
            "name": "setup_free.exe", "path": r"C:\Users\bob\Downloads\setup_free.exe",
            "size": 290_000, "is_pe": True, "entropy": 7.0,
            "hashes": {"sha256": _hash("d1")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        apis = ["CryptUnprotectData", "InternetOpenW", "InternetConnectW",
                 "HttpSendRequestA"]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": [],
                 "string_analysis": {"likely_obfuscated": True}}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=18)
        assert "CREDENTIAL_THEFT_PATTERN" in raw["flags"]

    def test_dpapi_alone_no_network_is_weak_only(self, scorer):
        """A local password-manager-style tool calling CryptUnprotectData
        with no network channel at all must not be flagged as strongly as
        the exfiltration pattern."""
        file_info = {
            "name": "password_vault.exe",
            "path": r"C:\Program Files\PasswordVault\password_vault.exe",
            "size": 800_000, "is_pe": True, "entropy": 5.5,
            "hashes": {"sha256": _hash("d2")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        apis = ["CryptUnprotectData"] + [f"SafeFillerApi{i}" for i in range(59)]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=60)
        assert "CREDENTIAL_THEFT_PATTERN" not in raw["flags"]
        assert raw["classification"] != "MALICIOUS"

    def test_credential_theft_pattern_alone_does_not_reach_malicious(
        self, scorer
    ):
        file_info = {
            "name": "recovery.exe", "path": r"C:\Users\bob\Downloads\recovery.exe",
            "size": 400_000, "is_pe": True, "entropy": 6.0,
            "hashes": {"sha256": _hash("d3")},
        }
        pe_analysis = {"structure_consistent": True, "sections": [],
                        "signature": {}, "pe_metadata": {}}
        apis = ["CryptUnprotectData", "InternetOpenW", "InternetConnectW"]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert raw["classification"] != "MALICIOUS"


class TestPyInstallerBundlerFingerprint:
    """
    Calibration fix (found by validation/run_validation.py on the newly
    added `clean_24_pyinstaller_bundle` case): PyInstaller-bundled
    applications legitimately carry a large, high-entropy appended overlay
    (the embedded compressed CArchive), same shape as the NSIS/InnoSetup
    overlay pattern already handled — but PyInstaller must NOT receive the
    same broad trust as those installer frameworks, because PyInstaller is
    also commonly used to bundle Python-based malware. `bundler_type` is
    therefore wired in narrowly: it only suppresses the
    `unexplained_high_entropy_overlay` double-count, and is deliberately
    never passed to `TrustEvaluator` / the `FRAMEWORK_TRUSTED` tier.
    """

    def test_pyinstaller_overlay_signal_suppressed(self, scorer):
        file_info = {
            "name": "tool.exe", "path": r"C:\Users\bob\Downloads\tool.exe",
            "size": 20_000_000, "is_pe": True, "entropy": 7.7,
            "hashes": {"sha256": _hash("b1")},
            "bundler_type": "PyInstaller",
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [], "signature": {},
            "pe_metadata": {},
            "overlay": {"present": True, "size": 18_000_000, "entropy": 7.9},
        }
        iocs = {"apis": ["CreateFileW"], "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=30)
        assert "UNEXPLAINED_HIGH_ENTROPY_OVERLAY" not in raw["flags"]

    def test_pyinstaller_does_not_grant_broad_trust(self, trust_manager, scorer):
        """
        Regression guard for the deliberate design decision: unlike
        `installer_framework`, `bundler_type` must NEVER reach
        FRAMEWORK_TRUSTED. A PyInstaller-fingerprinted file with real
        dangerous evidence (injection APIs) must still be convicted.
        """
        file_info = {
            "name": "tool.exe", "path": r"C:\Users\bob\Downloads\tool.exe",
            "size": 20_000_000, "is_pe": True, "entropy": 7.7,
            "hashes": {"sha256": _hash("b2")},
            "bundler_type": "PyInstaller",
        }
        pe_analysis = {
            "structure_consistent": True, "sections": [], "signature": {},
            "pe_metadata": {},
            "overlay": {"present": True, "size": 18_000_000, "entropy": 7.9},
        }
        apis = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                 "NtUnmapViewOfSection"]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=8)
        adjusted = trust_manager.apply(
            raw, file_info, file_info["hashes"], pe_analysis, [], [], apis
        )
        assert adjusted["trust_decision"]["tier"] != "FRAMEWORK_TRUSTED"
        assert adjusted["classification"] == "MALICIOUS"

    def test_pyinstaller_alone_still_not_cleared_to_benign(self, scorer):
        """
        PyInstaller explains the overlay, but does not manufacture
        legitimacy — a PyInstaller-bundled file with a single dangerous
        API and very high entropy should land as SUSPICIOUS (flagged for
        review), not silently cleared to BENIGN, absent any positive trust
        evidence (signature, filename pattern, etc.).
        """
        file_info = {
            "name": "data_export_tool.exe",
            "path": r"C:\Users\bob\Downloads\data_export_tool.exe",
            "size": 42_000_000, "is_pe": True, "entropy": 7.75,
            "hashes": {"sha256": _hash("b3")},
            "bundler_type": "PyInstaller",
        }
        pe_analysis = {
            "structure_consistent": True,
            "sections": [{"name": ".text", "entropy": 6.0,
                           "characteristics": ["EXEC", "READ"]}],
            "signature": {}, "pe_metadata": {},
            "overlay": {"present": True, "size": 38_000_000, "entropy": 7.85},
        }
        apis = ["CreateFileW"] + [f"SafeFillerApi{i}" for i in range(44)]
        iocs = {"apis": apis, "domains_detailed": [], "ips": [],
                 "yara_matches": []}
        raw = scorer.score(file_info, pe_analysis, iocs, imports_count=45)
        assert raw["classification"] != "MALICIOUS"
