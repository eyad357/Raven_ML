"""
Raven Threat Scorer v9.1
========================
Professional Adaptive Malware Classification Engine

v9.1 changes (production hardening phase 2)
--------------------------------------------
* BayesianCombiner._CATEGORY_MAP promoted from a local variable rebuilt on
  every _category() call to a class-level constant allocated once at import
  time.  _category() is invoked once per evidence signal per analysis run;
  with 15–25 signals typical this eliminates 15–25 redundant dict allocations
  and garbage-collection cycles per scan at zero correctness cost.

ALL v9.0 AND EARLIER CHANGES PRESERVED VERBATIM.
-------------------------------------------------

v9.0 improvements over v8.0
----------------------------

RISK SCORE CALIBRATION  (IMPROVED)
  * `BayesianCombiner.probability_to_score()` now soft-caps the Bayesian
    probability at 0.97 before converting to an integer score. This prevents
    the pure probabilistic engine from producing 100/100 on moderate-but-
    corroborating evidence. Hard rules (KNOWN_BAD_HASH, C2_ACTIVE) can still
    push the final score to 100 via their `min_score` override.

  * Score of 100/100 now requires overwhelming converging evidence:
    multiple DEFINITIVE signals OR a confirmed known-bad hash match.
    A single YARA match + suspicious domain can no longer produce 100/100.

CONFIDENCE REALISM  (IMPROVED)
  * `ConfidenceCalculator.calculate()` now enforces tiered confidence ceilings
    based on the number of independently-converging evidence categories
    (YARA, dangerous APIs, C2 contact, behavioral chains):
      - 4+ converging: ≤ 0.94 (only known-bad hash reaches this)
      - 3 converging:  ≤ 0.90
      - 2 converging:  ≤ 0.84
      - 1 converging:  ≤ 0.78
      - 0 converging:  ≤ 0.72
  * Known-bad hash is exempt from these caps (ground truth evidence).
  * This eliminates unrealistic 99% confidence on single-category evidence.

ALL v8.0 CHANGES PRESERVED VERBATIM.
--------------------------------------
"""

from __future__ import annotations

import json
import logging
import math
import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import (
    Any, Callable, Dict, FrozenSet, List, Optional,
    Protocol, Set, Tuple, runtime_checkable,
)

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — ENUMERATIONS & CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

class Classification(Enum):
    BENIGN     = "BENIGN / LOW RISK"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS  = "MALICIOUS"
    UNKNOWN    = "UNKNOWN"


class RiskLevel(Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


class APIRiskTier(Enum):
    SAFE      = 0
    ELEVATED  = 1
    DANGEROUS = 2
    CRITICAL  = 3


class SignalStrength(Enum):
    WEAK       = 0.20
    MODERATE   = 0.40
    STRONG     = 0.65
    DEFINITIVE = 0.90


_CONFIDENCE_HIGH   = 0.80
_CONFIDENCE_MEDIUM = 0.50
_CONFIDENCE_LOW    = 0.30

_SCORE_MALICIOUS   = 70
_SCORE_SUSPICIOUS  = 40

# Score ceilings
_CLEAN_PROFILE_SCORE_CAP     = 35   # no dangerous signals at all
_KNOWN_GOOD_SCORE_CAP        = 20   # positively identified as trusted
_NON_PE_CLEAN_PROFILE_CAP    = 25   # non-PE file with no YARA / C2 (v7.0)

# ── Publisher whitelist ───────────────────────────────────────────────────────
_KNOWN_GOOD_PUBLISHERS: FrozenSet[str] = frozenset({
    "microsoft corporation", "microsoft windows", "microsoft",
    "python software foundation",
    "google llc", "google inc", "google",
    "mozilla corporation", "mozilla foundation",
    "adobe inc", "adobe systems",
    "oracle corporation", "oracle america",
    "the openssl project", "7-zip", "vlc media player",
    "videolan", "audacity team", "libreoffice",
    "winrar gmbh", "apple inc",
    "canonical ltd", "linux foundation",
    "jetbrains s.r.o",
    "nullsoft scriptable install system",
    "inno setup",
    "the git development community",
    "git for windows",
    "mingw-w64 project",
    "cmake project",
    "rust foundation",
})

_KNOWN_GOOD_FILENAME_PATTERNS: Tuple[str, ...] = (
    "python-", "firefox-", "firefox setup",
    "chrome", "googlechrome",
    "vlc-", "7z", "winrar", "libreoffice",
    "openjdk", "jdk-", "jre-", "node-", "nodejs",
    "vscode", "code-", "git-", "putty", "winscp",
    "npcap-", "wireshark-", "audacity-", "gimp-", "inkscape-",
)

_KNOWN_GOOD_DOMAINS: FrozenSet[str] = frozenset({
    "microsoft.com", "windows.com", "windowsupdate.com",
    "msftconnecttest.com", "msftncsi.com", "live.com",
    "office.com", "azure.com", "azureedge.net",
    "microsoftonline.com", "akamaiedge.net", "akamai.net",
    "python.org", "pypi.org", "pythonhosted.org", "files.pythonhosted.org",
    "google.com", "googleapis.com", "gstatic.com",
    "apple.com", "icloud.com",
    "mozilla.org", "firefox.com",
    "cloudflare.com", "cloudflare.net", "fastly.net",
    "amazonaws.com", "awsstatic.com",
    "digicert.com", "verisign.com", "letsencrypt.org",
    "ocsp.microsoft.com", "crl.microsoft.com",
    "github.com", "githubusercontent.com", "nuget.org",
    "localhost", "example.com", "example.org",
})


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — VALUE OBJECTS
# ══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class FileIdentity:
    file_name:             str
    file_path:             str
    sha256:                str
    md5:                   str
    file_size:             int
    is_pe:                 bool
    is_dotnet:             bool
    is_whitelisted_name:   bool
    is_system_path:        bool
    is_signed:             bool
    signature_valid:       bool
    publisher:             str
    reputation_status:     str
    reputation_confidence: float
    entropy_profile_ok:    bool
    publisher_trusted:     bool = False
    # v10.0 NEW: installer-framework fingerprint (NSIS / InnoSetup / MSI / ...)
    # detected by file_analyzer.py from header signatures. This is
    # evidence-based (a structural fingerprint of the file itself), not a
    # filename or vendor claim, so it is safe to use as one input among
    # several — see PART 2 of the accuracy audit.
    installer_framework:   Optional[str] = None
    # v10.3 NEW: a bundler fingerprint (currently PyInstaller) that
    # legitimately explains a large high-entropy overlay, but — unlike
    # installer_framework — is deliberately NEVER passed to TrustEvaluator
    # / the FRAMEWORK_TRUSTED tier. PyInstaller bundles Python-based
    # malware about as often as legitimate tools, so it must not grant
    # broader trust; it only prevents double-counting the SAME entropy
    # evidence as two independent signals.
    bundler_type:          Optional[str] = None

    @property
    def is_known_bad(self) -> bool:
        return self.reputation_status == "known_bad"

    @property
    def is_known_good(self) -> bool:
        return self.reputation_status in ("known_good", "known_system")

    @property
    def is_system_process(self) -> bool:
        return (self.is_whitelisted_name or self.is_system_path
                or self.reputation_status == "known_system")

    @property
    def trust_score(self) -> float:
        t = 0.0
        if self.is_known_good:       t += 0.35
        if self.publisher_trusted:   t += 0.25
        if self.is_signed:           t += 0.15
        if self.signature_valid:     t += 0.20
        if self.is_system_path:      t += 0.15
        if self.entropy_profile_ok:  t += 0.10
        if self.is_known_bad:        return 0.0
        return min(t, 1.0)

    @property
    def is_trusted(self) -> bool:
        return (not self.is_known_bad) and (self.trust_score >= 0.55)


@dataclass(frozen=True)
class AnalysisRequest:
    file_info:     Dict[str, Any]
    pe_analysis:   Dict[str, Any]
    iocs:          Dict[str, Any]
    imports_count: int

    @classmethod
    def create(
        cls,
        file_info:     Optional[Dict[str, Any]] = None,
        pe_analysis:   Optional[Dict[str, Any]] = None,
        iocs:          Optional[Dict[str, Any]] = None,
        imports_count: int = 0,
    ) -> "AnalysisRequest":
        return cls(
            file_info     = file_info     or {},
            pe_analysis   = pe_analysis   or {},
            iocs          = iocs          or {},
            imports_count = max(0, imports_count),
        )


@dataclass(frozen=True)
class APIHit:
    original:   str
    normalized: str
    tier:       APIRiskTier
    reason:     str


@dataclass(frozen=True)
class BehavioralChain:
    name:        str
    description: str
    risk:        int
    match_ratio: float


@dataclass(frozen=True)
class NetworkProfile:
    beaconing_detected: bool
    beaconing_score:    float
    dga_probability:    float
    c2_likelihood:      float
    profile_label:      str
    total_connections:  int
    domain_count:       int
    ip_count:           int
    whitelisted_ratio:  float = 0.0


@dataclass(frozen=True)
class SectionProfile:
    section_count:         int
    suspicious_names:      Tuple[Dict[str, str], ...]
    executable_writable:   Tuple[Dict[str, str], ...]
    high_entropy_sections: Tuple[Dict[str, Any], ...]
    zero_size_sections:    Tuple[Dict[str, str], ...]
    anomaly_count:         int
    section_risk_score:    float


@dataclass(frozen=True)
class EvidenceSignal:
    key:      str
    label:    str
    strength: SignalStrength
    positive: bool


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — ANALYSIS CONTEXT
# ══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class AnalysisContext:
    identity:                       FileIdentity
    api_hits:                       Tuple[APIHit, ...]
    api_tier_counts:                Dict[str, int]
    behavioral_chains:              Tuple[BehavioralChain, ...]
    chain_risk_score:               int
    network:                        NetworkProfile
    sections:                       SectionProfile
    string_likely_obfusc:           bool
    pe_entropy:                     float
    pe_structure_ok:                bool
    yara_match_count:               int
    yara_match_names:               Tuple[str, ...]
    event_timeline:                 Tuple[Dict[str, Any], ...]
    system_has_network_activity:    bool
    system_has_injection_behavior:  bool
    system_has_section_anomaly:     bool
    # v10.0 NEW — wired in from file_analyzer.py / pe_parser.py, previously
    # computed upstream but never consumed by the scoring engine:
    has_embedded_pe:                 bool  = False   # polyglot/dropper indicator
    overlay_present:                 bool  = False
    overlay_size:                    int   = 0
    overlay_entropy:                 float = 0.0
    # v10.2 NEW — wired in from ioc_extractor.py's powershell_commands
    # field, previously computed but never consumed by the scoring engine:
    powershell_encoded_command:      bool  = False   # -enc/-encodedcommand seen
    powershell_suspicious_flag_count: int  = 0        # other suspicious flags

    @property
    def dangerous_api_count(self) -> int:
        return (self.api_tier_counts.get("dangerous", 0)
                + self.api_tier_counts.get("critical", 0))

    @property
    def total_connections(self) -> int:
        return self.network.total_connections

    @property
    def c2_likelihood(self) -> float:
        return self.network.c2_likelihood

    @property
    def has_c2_contact(self) -> bool:
        return self.c2_likelihood > 60.0

    @property
    def is_clean_profile(self) -> bool:
        """True when no dangerous APIs, no C2/DGA network evidence, no
        obfuscated strings, no YARA, no bad PE sections, and no
        embedded-PE/polyglot dropper indicator.

        v10.1: previously only checked confirmed C2 contact
        (c2_likelihood > 60%), which left a gap for non-PE artifacts
        (scripts, script-based loaders) that have no PE imports at all —
        their only evidence is network (DGA-scored domains) and string
        (obfuscation) signals, and those were being silently erased by
        the non-PE clean-profile score cap even when DGA_DETECTED /
        OBFUSCATED_STRINGS had fired. Thresholds match the ones that
        actually gate those evidence signals in EvidenceAssembler
        (dga_probability > 65, c2_likelihood > 30 for "possible" C2).
        """
        return (
            self.dangerous_api_count == 0
            and not self.has_c2_contact
            and self.network.c2_likelihood <= 30.0
            and self.network.dga_probability <= 65.0
            and not self.string_likely_obfusc
            and self.yara_match_count == 0
            and self.sections.anomaly_count == 0
            and not self.has_embedded_pe
            and not self.powershell_encoded_command
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "identity": {
                "file_name":          self.identity.file_name,
                "file_size":          self.identity.file_size,
                "is_pe":              self.identity.is_pe,
                "is_dotnet":          self.identity.is_dotnet,
                "reputation_status":  self.identity.reputation_status,
                "trust_score":        round(self.identity.trust_score, 3),
                "is_system_process":  self.identity.is_system_process,
                "is_trusted":         self.identity.is_trusted,
                "signed":             self.identity.is_signed,
                "signature_valid":    self.identity.signature_valid,
                "publisher":          self.identity.publisher,
                "publisher_trusted":  self.identity.publisher_trusted,
                "entropy_profile_ok": self.identity.entropy_profile_ok,
            },
            "api_analysis": {
                "total":       sum(self.api_tier_counts.values()),
                "tier_counts": self.api_tier_counts,
                "hits": [
                    {"normalized": h.normalized, "tier": h.tier.name,
                     "reason": h.reason}
                    for h in self.api_hits
                ],
            },
            "behavioral_chains": [
                {"name": c.name, "description": c.description,
                 "risk": c.risk, "match_ratio": round(c.match_ratio, 2)}
                for c in self.behavioral_chains
            ],
            "network": {
                "profile":            self.network.profile_label,
                "total_connections":  self.network.total_connections,
                "c2_likelihood":      round(self.network.c2_likelihood, 1),
                "dga_probability":    round(self.network.dga_probability, 1),
                "beaconing_detected": self.network.beaconing_detected,
                "whitelisted_ratio":  round(self.network.whitelisted_ratio, 3),
            },
            "pe": {
                "entropy":      round(self.pe_entropy, 4),
                "structure_ok": self.pe_structure_ok,
                "section_count":       self.sections.section_count,
                "anomaly_count":       self.sections.anomaly_count,
                "string_obfuscated":   self.string_likely_obfusc,
            },
            "sections": {
                "count":         self.sections.section_count,
                "anomaly_count": self.sections.anomaly_count,
                "suspicious_names":      list(self.sections.suspicious_names),
                "executable_writable":   list(self.sections.executable_writable),
                "high_entropy_sections": list(self.sections.high_entropy_sections),
            },
            "yara": {
                "match_count": self.yara_match_count,
                "matches":     list(self.yara_match_names),
            },
            "timeline_events": len(self.event_timeline),
        }


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — SCORING RESULT  (v7.1: +human_summary)
# ══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class ScoringResult:
    score:          int
    classification: Classification
    risk_level:     RiskLevel
    confidence:     float
    flags:          Tuple[str, ...]
    explanations:   Tuple[str, ...]
    signals:        Tuple[EvidenceSignal, ...]
    context:        Dict[str, Any]
    scoring_errors: Tuple[str, ...]

    @property
    def verdict(self) -> str:
        return {
            Classification.MALICIOUS:  "Dangerous",
            Classification.SUSPICIOUS: "Suspicious",
            Classification.BENIGN:     "Safe",
            Classification.UNKNOWN:    "Unknown",
        }[self.classification]

    # ── v7.1: Human-readable summary ─────────────────────────────────────────
    def _build_human_summary(self) -> Dict[str, Any]:
        """
        Generate a verdict-calibrated plain-English summary.

        Rules
        -----
        - BENIGN : no alarming language, reassuring framing
        - SUSPICIOUS : hedged language — "potential", "possible", "observed"
        - MALICIOUS  : definitive language — "detected", "confirmed"

        This summary is the single source of truth for the UI's reason list.
        All reasons it returns are consistent with the final verdict.
        """
        cls  = self.classification
        sc   = self.score
        conf = self.confidence
        ctx  = self.context

        net       = ctx.get("network", {})
        pe        = ctx.get("pe", {})
        api_tiers = ctx.get("api_analysis", {}).get("tier_counts", {})
        yara_cnt  = ctx.get("yara", {}).get("match_count", 0)
        yara_names= ctx.get("yara", {}).get("matches", [])
        ident     = ctx.get("identity", {})
        chains    = ctx.get("behavioral_chains", [])

        entropy         = pe.get("entropy", 0.0)
        structure_ok    = pe.get("structure_ok", True)
        c2_likelihood   = net.get("c2_likelihood", 0.0)
        dga_probability = net.get("dga_probability", 0.0)
        total_conns     = net.get("total_connections", 0)
        wl_ratio        = net.get("whitelisted_ratio", 0.0)
        dangerous_apis  = api_tiers.get("dangerous", 0)
        critical_apis   = api_tiers.get("critical", 0)
        publisher_ok    = ident.get("publisher_trusted", False)
        is_signed       = ident.get("signed", False)
        anomaly_count   = pe.get("anomaly_count", 0)
        section_count   = pe.get("section_count", 0)

        reasons: List[str] = []
        context_note: Optional[str] = None

        # ── BENIGN ────────────────────────────────────────────────────────────
        if cls == Classification.BENIGN:
            verdict_sentence = (
                f"This file presents a low-risk profile. "
                f"The automated analysis did not identify significant malicious indicators "
                f"(risk score: {sc}/100)."
            )
            reasons.append("No malicious signatures or behavior patterns were detected.")
            if yara_cnt == 0:
                reasons.append("YARA signature scan returned no matches against known malware families.")
            if total_conns == 0:
                reasons.append("No external network connections or remote server references were identified.")
            elif wl_ratio >= 0.80:
                reasons.append(
                    f"Network references ({total_conns} total) consist predominantly of "
                    f"recognised, whitelisted infrastructure ({int(wl_ratio*100)}% verified)."
                )
            elif total_conns > 0:
                reasons.append(
                    f"Network references detected ({total_conns} total) — "
                    f"no confirmed command-and-control indicators found."
                )
            if dangerous_apis + critical_apis == 0:
                reasons.append("No high-risk system API calls were identified in the import table.")
            elif dangerous_apis > 0:
                # Even for BENIGN, mention if slightly elevated (rare, trust-manager capped)
                reasons.append(
                    f"{dangerous_apis} elevated API call(s) noted; "
                    f"risk was assessed as within normal software behaviour bounds."
                )
            if publisher_ok or is_signed:
                reasons.append("File metadata indicates a trusted or digitally-signed origin.")
            if entropy > 0 and entropy <= 6.5:
                context_note = f"File entropy ({entropy:.3f}) is within the normal range for uncompressed executables."
            elif entropy > 6.5 and entropy <= 7.2:
                context_note = (
                    f"File entropy ({entropy:.3f}) is slightly elevated, "
                    f"consistent with compressed resources in legitimate software."
                )

        # ── SUSPICIOUS ────────────────────────────────────────────────────────
        elif cls == Classification.SUSPICIOUS:
            verdict_sentence = (
                f"This file exhibits patterns that warrant closer inspection. "
                f"While no definitive malicious behaviour was confirmed, "
                f"some indicators are unusual (risk score: {sc}/100)."
            )
            if yara_cnt > 0:
                top_names = ", ".join(yara_names[:3]) if yara_names else ""
                suffix    = f" ({top_names})" if top_names else ""
                reasons.append(
                    f"Possible signature match: {yara_cnt} YARA rule(s) triggered{suffix} — "
                    f"manual review recommended."
                )
            if critical_apis > 0:
                reasons.append(
                    f"Advanced API call(s) observed that are associated with "
                    f"code-injection techniques ({critical_apis} critical-tier import(s))."
                )
            elif dangerous_apis > 0:
                reasons.append(
                    f"Potentially elevated system API usage detected "
                    f"({dangerous_apis} call(s) in the dangerous tier)."
                )
            if c2_likelihood > 30.0:
                reasons.append(
                    f"Possible network indicator: estimated C2 likelihood is "
                    f"{c2_likelihood:.0f}% — further network forensics may be warranted."
                )
            elif dga_probability > 40.0:
                reasons.append(
                    f"Domain generation pattern observed (probability {dga_probability:.0f}%) — "
                    f"could indicate evasive network behaviour."
                )
            if entropy > 7.2:
                reasons.append(
                    f"High file entropy ({entropy:.3f}) may indicate packing or obfuscation."
                )
            if anomaly_count > 0 and not structure_ok:
                reasons.append(
                    f"PE structure anomaly detected ({anomaly_count} irregularity(ies)); "
                    f"this can be a sign of tampering."
                )
            if chains:
                top_chain = chains[0]
                reasons.append(
                    f"Behavioural chain '{top_chain.get('name','')}' observed: "
                    f"{top_chain.get('description','')} — investigation suggested."
                )
            if not reasons:
                reasons.append(
                    "Multiple low-confidence indicators converge, "
                    "suggesting this file merits manual review."
                )
            context_note = (
                "No single indicator is conclusive. Treat this file with caution "
                "until further analysis confirms its intent."
            )

        # ── MALICIOUS ─────────────────────────────────────────────────────────
        else:  # Classification.MALICIOUS
            verdict_sentence = (
                f"Strong evidence of malicious behaviour was detected in this file. "
                f"The risk score of {sc}/100 reflects multiple converging malicious indicators. "
                f"Immediate action is recommended."
            )
            if yara_cnt > 0:
                top_names = ", ".join(yara_names[:3]) if yara_names else ""
                suffix    = f" ({top_names})" if top_names else ""
                reasons.append(
                    f"YARA engine matched {yara_cnt} known-malware signature(s){suffix}."
                )
            if critical_apis > 0:
                reasons.append(
                    f"Critical-tier API calls detected ({critical_apis}) — "
                    f"these are strongly associated with process hollowing and code injection."
                )
            elif dangerous_apis >= 2:
                reasons.append(
                    f"Multiple dangerous API calls detected ({dangerous_apis}) — "
                    f"indicative of process manipulation capabilities."
                )
            if c2_likelihood > 60.0:
                reasons.append(
                    f"Command-and-control communication detected "
                    f"(C2 likelihood: {c2_likelihood:.0f}%)."
                )
            if dga_probability > 65.0:
                reasons.append(
                    f"Domain generation algorithm detected "
                    f"(probability: {dga_probability:.0f}%) — a hallmark of advanced malware."
                )
            if entropy > 7.2:
                reasons.append(
                    f"File entropy is critically high ({entropy:.3f}), "
                    f"strongly suggesting packing or encrypted payload."
                )
            if not structure_ok:
                reasons.append(
                    "PE structure is malformed — a common technique used to evade analysis tools."
                )
            for chain in chains[:2]:
                reasons.append(
                    f"Attack chain '{chain.get('name','')}' confirmed: "
                    f"{chain.get('description','')} (risk: {chain.get('risk','')})."
                )
            if not reasons:
                reasons.append(
                    "Multiple strong malicious indicators converge, "
                    "producing a high composite risk score."
                )
            context_note = (
                "Do not execute this file. Quarantine or delete it and "
                "investigate any systems where it may have been run."
            )

        return {
            "verdict_sentence": verdict_sentence,
            "reasons":          reasons[:6],   # cap at 6 to avoid clutter
            "context_note":     context_note,
            "score":            sc,
            "verdict":          self.verdict,
            "classification":   self.classification.value,
        }

    def to_dict(self) -> Dict[str, Any]:
        base = {
            "score":          self.score,
            "classification": self.classification.value,
            "risk_level":     self.risk_level.value,
            "verdict":        self.verdict,
            "confidence":     round(self.confidence, 3),
            "flags":          list(self.flags),
            "explanations":   list(self.explanations),
            "signals": [
                {"key": s.key, "label": s.label,
                 "strength": s.strength.name, "positive": s.positive}
                for s in self.signals
            ],
            "context":        self.context,
            "scoring_errors": list(self.scoring_errors),
        }
        # v7.1: attach human_summary
        try:
            base["human_summary"] = self._build_human_summary()
        except Exception as exc:
            logger.warning("human_summary generation failed: %s", exc)
            base["human_summary"] = {
                "verdict_sentence": f"{self.verdict} — score {self.score}/100.",
                "reasons":          [],
                "context_note":     None,
                "score":            self.score,
                "verdict":          self.verdict,
                "classification":   self.classification.value,
            }
        return base


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — REPUTATION STORE
# ══════════════════════════════════════════════════════════════════════════════

class ReputationStore:
    _BUILTIN_KNOWN_GOOD: Dict[str, str] = {
        "d76cd0a66a75c7ce7e8c11d5e3a2b1fc5d0dc7e30d40dded9eac98b3a7afaccc": "python-3.11.0-amd64.exe",
        "f7c1ea61f46e1d0c3eb2e0e61a1a01d88e98f7f7e0c7a28b7b1ad05e9e28c99b": "python-3.12.0-amd64.exe",
    }

    def __init__(self, db_path: str = "reputation_db.json"):
        self._db_path    = db_path
        self._known_bad:    Set[str]       = set()
        self._known_good:   Set[str]       = set(self._BUILTIN_KNOWN_GOOD.keys())
        self._known_system: Dict[str, str] = dict(self._BUILTIN_KNOWN_GOOD)
        self._cache:        Dict[str, Tuple[str, float, str]] = {}
        self._load()

    def _load(self) -> None:
        if not os.path.isfile(self._db_path):
            return
        try:
            with open(self._db_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self._known_bad.update(data.get("known_bad", []))
            self._known_good.update(data.get("known_good", []))
            self._known_system.update(data.get("known_system", {}))
        except Exception as exc:
            logger.warning("ReputationStore load failed: %s", exc)

    def lookup(self, sha256: str) -> Tuple[str, float, str]:
        if not sha256:
            return "unknown", 0.0, "no_hash"
        if sha256 in self._cache:
            return self._cache[sha256]
        if sha256 in self._known_bad:
            result = ("known_bad", 1.0, "db_match")
        elif sha256 in self._known_good:
            label  = self._known_system.get(sha256, "known_good")
            result = ("known_good", 0.95, label)
        else:
            result = ("unknown", 0.0, "not_found")
        self._cache[sha256] = result
        return result

    def add_bad(self, sha256: str) -> None:
        self._known_bad.add(sha256)
        self._cache.pop(sha256, None)

    def add_good(self, sha256: str, label: str = "user_whitelist") -> None:
        self._known_good.add(sha256)
        self._known_system[sha256] = label
        self._cache.pop(sha256, None)


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6 — ADAPTIVE WEIGHT DB
# ══════════════════════════════════════════════════════════════════════════════

class AdaptiveWeightDB:
    _DEFAULTS: Dict[str, float] = {
        "critical_api":            1.5,
        "dangerous_api":           1.0,
        "elevated_api":            0.3,
        "very_high_entropy":       1.1,
        "elevated_entropy":        0.5,
        "obfuscated_strings":      0.7,
        "packer_section_names":    0.8,
        "exec_writable_section":   0.6,
        "high_entropy_sections":   0.7,
        "broken_pe":               0.9,
        "invalid_pe":              0.8,
        "dga_detected":            1.0,
        "c2_active":               1.4,
        "beaconing":               0.9,
        "excessive_network":       0.6,
        "known_good_identity":    -0.9,
        "signed_trusted":         -0.6,
        "low_entropy":            -0.4,
        "normal_import_count":    -0.2,
        "massive_network":         0.5,
        "high_network":            0.3,
        "moderate_network":        0.1,
        "known_good_network":     -0.3,
        "low_import_count":        0.2,
        "heavily_packed":          0.7,
        "large_file_low_imports":  0.3,
        "legitimate_installer":   -0.5,
        "dotnet_managed_binary":  -0.2,
    }

    def __init__(self, db_path: str = "weights_db.json"):
        self._db_path = db_path
        self.weights: Dict[str, float] = dict(self._DEFAULTS)
        self._feedback_log: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not os.path.isfile(self._db_path):
            return
        try:
            with open(self._db_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            for k, v in data.get("weights", {}).items():
                if isinstance(v, (int, float)):
                    self.weights[k] = float(v)
        except Exception as exc:
            logger.warning("AdaptiveWeightDB load failed: %s", exc)

    def get(self, key: str) -> float:
        return self.weights.get(key, 1.0)

    def record_feedback(
        self,
        file_hash:   str,
        predicted:   str,
        actual:      str,
        signal_keys: List[str],
    ) -> None:
        self._feedback_log.append({
            "ts":          time.time(),
            "hash":        file_hash[:16],
            "predicted":   predicted,
            "actual":      actual,
            "signal_keys": signal_keys,
        })


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 7 — API DATABASE
# ══════════════════════════════════════════════════════════════════════════════

class APIDatabase:
    """
    Classifies individual imported API names into risk tiers.

    Tier mapping
    ------------
    SAFE      — benign, no risk contribution
    ELEVATED  — single weak signal; legitimate use very common
    DANGEROUS — meaningful signal; suspicious in combination
    CRITICAL  — almost exclusively used by malicious code

    v7.0 demotions (unchanged)
    --------------------------
    * WinInet/WinHTTP     : DANGEROUS → ELEVATED
    * CreateService       : CRITICAL  → DANGEROUS
    * AdjustTokenPriv     : DANGEROUS → ELEVATED
    * LookupPrivilegeVal  : removed from DANGEROUS entirely
    """

    _CRITICAL: FrozenSet[str] = frozenset({
        "ntunmapviewofsection", "ntwritevirtualmemory",
        "ntqueueapcthread", "ntcreatethread", "ntcreatethradeex",
        "zwunmapviewofsection", "zwwritevirtualmemory",
        "rtldecompressbuffer", "setwindowshookexa", "setwindowshookexw",
        "minidupmwritedump",
    })

    _DANGEROUS: FrozenSet[str] = frozenset({
        "virtualallocex", "writeprocessmemory", "readprocessmemory",
        "openprocess", "createremotethread", "createremotethreadex",
        "queueuserapc", "suspendthread", "resumethread",
        "getthreadcontext", "setthreadcontext",
        "rtlcreateprocessparametersex",
        "createprocesswithlogonw",
        "createservicew", "createservicea", "openservicew", "openservicea",
        "regsetvalueexa", "regsetvalueexw",
        "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
        "getprocaddress",
        "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
        "wnetaddconnection2a", "wnetaddconnection2w",
        "netshareadd",
        "createfilew", "createfilea",
        "deletefilea", "deletefilew",
        "movefileexw", "movefileexa",
    })

    # v10.4 NEW: the DANGEROUS tier above conflates two very different risk
    # profiles under one flat count:
    #   (a) process/memory-manipulation primitives — genuinely rare in
    #       benign software, and meaningfully alarming when several
    #       co-occur (that's an injection chain).
    #   (b) installer/service/file "housekeeping" primitives
    #       (CreateServiceW, RegSetValueExW, CreateFileW, ...) — completely
    #       routine for ANY non-trivial installer, driver package, or admin
    #       tool. A driver installer that creates a service, writes a
    #       registry key, and writes/moves files is just... installing
    #       software. Their co-occurrence is not independently suspicious
    #       the way multiple injection primitives co-occurring is.
    # Found via validation: unsigned driver/hypervisor installers (NVIDIA,
    # Docker Desktop, VirtualBox — all legitimately call CreateServiceW +
    # OpenServiceW + CreateFileW + RegSetValueExW) were scoring MALICIOUS
    # purely from DANGEROUS_API_MULTI treating 4 housekeeping calls as
    # equivalent to 4 injection primitives. See
    # PHASE3_FALSE_POSITIVE_REPORT.md for the full root-cause writeup.
    _DANGEROUS_INJECTION_SUBSET: FrozenSet[str] = frozenset({
        "virtualallocex", "writeprocessmemory", "readprocessmemory",
        "openprocess", "createremotethread", "createremotethreadex",
        "queueuserapc", "suspendthread", "resumethread",
        "getthreadcontext", "setthreadcontext",
        "rtlcreateprocessparametersex", "createprocesswithlogonw",
    })

    _ELEVATED: FrozenSet[str] = frozenset({
        # Networking — very common in legitimate software (v7.0: demoted)
        "internetopena", "internetopenw",
        "internetconnecta", "internetconnectw",
        "httpsendrequesta", "httpsendrequestwa",
        "internetreadfilea",
        "winhttpopenw", "winhttpsendrequest",
        "wsasocketa", "wsasocketw", "socket", "connect", "send", "recv",
        "gethostbyname", "getaddrinfo",
        # Privilege — common in legitimate tools (v7.0: demoted)
        "adjusttokenprivileges", "openprocesstoken",
        # Process / injection helpers
        "ntopensection", "mapviewoffile", "virtualprotect",
        "isdebuggerpresent", "checkremotedebuggerpresent",
        "outputdebugstringa", "outputdebugstringw",
        # Registry enumeration
        "regopenkeyexa", "regopenkeyexw",
        "regenumkeyexa", "regenumkeyexw",
        # Process listing
        "createtoolhelp32snapshot", "process32firstw", "process32nextw",
        # Credential-store decryption (DPAPI) — the single most common API
        # call across credential-stealer families (RedLine, Lumma,
        # AgentTesla, Azorult, LokiBot all use it to decrypt saved browser
        # passwords/cookies). ELEVATED, not DANGEROUS: legitimate software
        # (browsers themselves, password managers, VPN clients) also calls
        # this to read their OWN locally-stored secrets, so it must only
        # ever contribute alongside other evidence, never convict alone.
        "cryptunprotectdata",
    })

    @classmethod
    @lru_cache(maxsize=4096)
    def classify(cls, api: str) -> APIHit:
        norm = api.lower().strip()
        # Strip module prefix (e.g. "kernel32:CreateFileW" → "createfilew")
        if ":" in norm:
            norm = norm.split(":", 1)[1]
        if "!" in norm:
            norm = norm.split("!", 1)[1]

        if norm in cls._CRITICAL:
            return APIHit(api, norm, APIRiskTier.CRITICAL,
                          "critical process/memory manipulation")
        if norm in cls._DANGEROUS:
            return APIHit(api, norm, APIRiskTier.DANGEROUS,
                          "dangerous process/registry/file operation")
        if norm in cls._ELEVATED:
            return APIHit(api, norm, APIRiskTier.ELEVATED,
                          "elevated network/privilege/debug capability")
        return APIHit(api, norm, APIRiskTier.SAFE, "benign")


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 8 — NETWORK ANALYZER
# ══════════════════════════════════════════════════════════════════════════════

class NetworkAnalyzer:
    @classmethod
    def analyze(
        cls,
        domains_detailed: List[Dict[str, Any]],
        ips:              List[str],
    ) -> NetworkProfile:
        total        = len(domains_detailed) + len(ips)
        domain_count = len(domains_detailed)
        ip_count     = len(ips)

        if total == 0:
            return NetworkProfile(
                beaconing_detected=False, beaconing_score=0.0,
                dga_probability=0.0, c2_likelihood=0.0,
                profile_label="none", total_connections=0,
                domain_count=0, ip_count=0, whitelisted_ratio=0.0,
            )

        # Whitelist ratio
        wl_count = sum(
            1 for d in domains_detailed
            if isinstance(d, dict) and d.get("whitelisted", False)
        )
        wl_ratio = wl_count / max(domain_count, 1) if domain_count else 0.0

        # DGA
        dga_prob = cls._dga_probability(domains_detailed)

        # C2 likelihood
        c2_like  = cls._c2_likelihood(domains_detailed) * 100.0

        # Beaconing (requires timestamp data — not available in static analysis)
        beacon_score = 0.0
        beacon_detected = False

        profile = cls._profile_label(total, dga_prob * 100,
                                     c2_like, beacon_score * 100,
                                     wl_ratio)

        return NetworkProfile(
            beaconing_detected=beacon_detected,
            beaconing_score=beacon_score,
            dga_probability=round(dga_prob * 100, 1),
            c2_likelihood=round(c2_like, 1),
            profile_label=profile,
            total_connections=total,
            domain_count=domain_count,
            ip_count=ip_count,
            whitelisted_ratio=round(wl_ratio, 3),
        )

    @staticmethod
    def _dga_probability(domains: List[Dict[str, Any]]) -> float:
        """
        v8.0: Prefer `dga_score` from file_analyzer v8.0 when available.
              Falls back to internal consonant-ratio heuristic for backward
              compatibility with legacy domain_detailed entries.

        Uses a weighted averaging approach:
          - Entries with dga_score >= 0.55 count as full DGA hits
          - Entries with dga_score >= 0.35 count as half hits
          - Legacy consonant-ratio fallback used when dga_score is absent
        """
        if not domains:
            return 0.0
        candidates = [
            d for d in domains
            if isinstance(d, dict)
            and not d.get("whitelisted", False)
            and len(d.get("domain", "")) > 6
        ]
        if not candidates:
            return 0.0

        dga_score_total = 0.0
        for d in candidates:
            domain = d.get("domain", "")
            label = domain.split(".")[0].lower()
            if len(label) < 5:
                continue

            # v8.0: use pre-computed dga_score when available
            pre_score = d.get("dga_score")
            if pre_score is not None:
                if pre_score >= 0.55:
                    dga_score_total += 1.0
                elif pre_score >= 0.35:
                    dga_score_total += 0.5
                elif pre_score >= 0.20:
                    dga_score_total += 0.15
            else:
                # Legacy fallback: consonant-ratio heuristic
                alpha = [c for c in label if c.isalpha()]
                if not alpha:
                    continue
                consonants = sum(1 for c in alpha if c not in "aeiou")
                ratio = consonants / len(alpha)
                if ratio > 0.85:
                    dga_score_total += 1.0
                elif ratio > 0.75:
                    dga_score_total += 0.5

        return min(dga_score_total / max(len(candidates), 1), 1.0)

    @staticmethod
    def _detect_beaconing(ts: List[float]) -> float:
        if len(ts) < 4:
            return 0.0
        intervals = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
        mean      = sum(intervals) / len(intervals)
        if mean == 0:
            return 0.0
        variance  = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        cv        = (variance ** 0.5) / mean
        if   cv < 0.10: return 0.92
        elif cv < 0.30: return 0.65
        elif cv < 0.50: return 0.35
        return 0.05

    @staticmethod
    def _c2_likelihood(domains: List[Dict[str, Any]]) -> float:
        """
        v8.0: Now incorporates `dga_score` and `is_long_subdomain` from
              file_analyzer v8.0 for richer, more accurate C2 likelihood.

        Signal weights:
          c2_suspicion confirmed   → +1.00 (strongest signal)
          risk_level == "high"     → +0.50 (strong heuristic)
          dga_score >= 0.65        → +0.40 (high DGA probability)
          risk_level == "medium"   → +0.15 (weak signal)
          is_very_short_domain     → +0.15 (throwaway C2 pattern)
          is_long_subdomain        → +0.30 (DNS tunneling pattern)
          dga_score 0.40–0.65      → +0.20 (moderate DGA signal)

        The denominator uses a conservative scaling:
          max(len(non_wl) * 0.5, 1.0)
        This means a single strongly suspicious domain can produce a high
        likelihood (≥0.50), while a handful of weak signals are proportionally
        dampened.

        BACKWARD COMPATIBLE: All new fields are optional. Missing fields
        default to 0/False and the method degrades to v7.0 behavior.
        """
        if not domains:
            return 0.0
        non_wl = [d for d in domains
                  if isinstance(d, dict) and not d.get("whitelisted", False)]
        if not non_wl:
            return 0.0

        score = 0.0
        for d in non_wl:
            dga_s = float(d.get("dga_score") or 0.0)

            if d.get("c2_suspicion"):
                score += 1.0
            elif d.get("risk_level") == "high":
                score += 0.50
            elif d.get("risk_level") == "medium":
                score += 0.15

            # v8.0: additional signals from enriched metadata
            if d.get("is_long_subdomain"):
                score += 0.30
            if dga_s >= 0.65:
                score += 0.40
            elif dga_s >= 0.40:
                score += 0.20
            if d.get("is_very_short_domain"):
                score += 0.15

        return min(score / max(len(non_wl) * 0.5, 1.0), 1.0)

    @staticmethod
    def _profile_label(
        total: int, dga: float, c2: float, beacon: float,
        whitelisted_ratio: float = 0.0,
    ) -> str:
        if total == 0:     return "none"
        if c2   > 80.0:    return "c2_active"
        if dga  > 70.0:    return "dga_beaconing"
        if dga  > 45.0:    return "dga_patterns"         # v8.0: moderate DGA
        if beacon > 70.0:  return "beaconing"
        if whitelisted_ratio >= 0.60:
            if total > 100: return "known_good_massive"
            if total > 5:   return "known_good_traffic"
            return "minimal"
        if total > 100: return "massive_footprint"
        if total > 40:  return "high_footprint"
        if total > 8:   return "moderate_footprint"
        return "minimal"


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 9 — PE SECTION ANALYZER
# ══════════════════════════════════════════════════════════════════════════════

class PESectionAnalyzer:
    _PACKER_NAMES: FrozenSet[str] = frozenset({
        "upx", "upx0", "upx1", "upx2", "aspack", "petite", "fsg", "mew",
        "themida", "vmp", "vprotect", "enigma", "shield",
        "packed", "crypt", "stub", "loader",
    })

    @classmethod
    def analyze(cls, sections: List[Dict[str, Any]]) -> SectionProfile:
        if not sections:
            return SectionProfile(
                section_count=0, suspicious_names=(),
                executable_writable=(), high_entropy_sections=(),
                zero_size_sections=(), anomaly_count=0, section_risk_score=0.0,
            )

        susp_names: List[Dict[str, str]] = []
        exec_write: List[Dict[str, str]] = []
        hi_entropy: List[Dict[str, Any]] = []
        zero_size:  List[Dict[str, str]] = []

        for sec in sections:
            if not isinstance(sec, dict):
                continue
            name  = sec.get("name", "").lower().strip("\x00")
            chars = sec.get("characteristics", 0)
            entr  = float(sec.get("entropy", 0) or 0)

            if any(p in name for p in cls._PACKER_NAMES):
                susp_names.append({"name": name,
                                   "reason": "known_packer_section_name"})

            if isinstance(chars, int):
                if bool(chars & 0x20000000) and bool(chars & 0x80000000):
                    exec_write.append({"name": name,
                                       "reason": "exec_and_writable"})

            if entr > 7.0:
                hi_entropy.append({"name": name, "entropy": round(entr, 3),
                                   "reason": "high_entropy_section"})

            vsize = (sec.get("virtual_size", {}).get("decimal", 0)
                     if isinstance(sec.get("virtual_size"), dict)
                     else sec.get("virtual_size", 0))
            rsize = (sec.get("raw_size", {}).get("decimal", 0)
                     if isinstance(sec.get("raw_size"), dict)
                     else sec.get("raw_size", 0))
            if vsize == 0 and rsize > 0:
                zero_size.append({"name": name,
                                  "reason": "zero_virtual_nonzero_raw"})

        anomalies = (len(susp_names) + len(exec_write)
                     + len(hi_entropy) + len(zero_size))
        return SectionProfile(
            section_count         = len(sections),
            suspicious_names      = tuple(susp_names),
            executable_writable   = tuple(exec_write),
            high_entropy_sections = tuple(hi_entropy),
            zero_size_sections    = tuple(zero_size),
            anomaly_count         = anomalies,
            section_risk_score    = float(min(anomalies * 10, 50)),
        )


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 10 — PLUGIN INTERFACE
# ══════════════════════════════════════════════════════════════════════════════

@runtime_checkable
class IScoringPlugin(Protocol):
    name:    str
    weight:  float
    enabled: bool

    def score(self, ctx: AnalysisContext) -> Tuple[float, List[EvidenceSignal]]:
        ...


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: List[IScoringPlugin] = []

    def register(self, plugin: IScoringPlugin) -> None:
        if not isinstance(plugin, IScoringPlugin):
            raise TypeError(f"{type(plugin).__name__} does not implement IScoringPlugin")
        self._plugins.append(plugin)

    def evaluate(
        self, ctx: AnalysisContext
    ) -> Tuple[float, List[EvidenceSignal], List[str]]:
        total   = 0.0
        signals: List[EvidenceSignal] = []
        errors:  List[str]            = []
        for plugin in self._plugins:
            if not plugin.enabled:
                continue
            try:
                raw, psigs = plugin.score(ctx)
                total  += raw * plugin.weight
                signals.extend(psigs)
            except Exception as exc:
                errors.append(f"plugin_{plugin.name}_error: {exc}")
        return total, signals, errors


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 11 — BAYESIAN COMBINER
# ══════════════════════════════════════════════════════════════════════════════

class BayesianCombiner:
    """
    Prior: 0.05 (5% base malicious rate)
    Correlation dampening within evidence categories prevents 5 correlated
    weak signals from equalling 5 independent strong ones.
    """

    PRIOR_MALICIOUS  = 0.05
    DAMPENING_FACTOR = 0.55

    # Mapping from signal key → evidence category.  Defined as a class
    # constant so the dict is allocated once at import time rather than
    # being reconstructed on every call to _category() (which is invoked
    # once per evidence signal per analysis run).
    _CATEGORY_MAP: Dict[str, str] = {
        "heavily_packed":          "packing",
        "large_file_low_imports":  "packing",
        "legitimate_installer":    "packing",
        "low_import_count":        "packing",
        "dotnet_managed_binary":   "packing",
        "known_installer_framework": "packing",
        "unexplained_high_entropy_overlay": "entropy",
        "embedded_pe_dropper":     "dropper",
        "powershell_encoded_command": "powershell",
        "powershell_suspicious_flags": "powershell",
        "credential_theft_pattern": "credential",
        "credential_store_access": "credential",
        "massive_network":         "network",
        "high_network":            "network",
        "moderate_network":        "network",
        "known_good_network":      "network",
        "c2_active":               "network",
        "dga_beaconing":           "network",
        "beaconing":               "network",
        "dga_detected":            "network",
        "excessive_network":       "network",
        "very_high_entropy":       "entropy",
        "elevated_entropy":        "entropy",
        "obfuscated_strings":      "strings",
        "string_obfuscated":       "strings",
        "packer_section_names":    "sections",
        "exec_writable_section":   "sections",
        "high_entropy_sections":   "sections",
        "broken_pe":               "sections",
        "invalid_pe":              "sections",
    }

    @classmethod
    def _category(cls, key: str) -> str:
        k = key.lower()
        if k in cls._CATEGORY_MAP:
            return cls._CATEGORY_MAP[k]
        if k.startswith(("critical_api", "dangerous_api", "elevated_api")):
            return "api"
        if k.startswith("chain_"):
            return "chain"
        if k.startswith("yara"):
            return "yara"
        return k

    @classmethod
    def combine(
        cls,
        signals: List[EvidenceSignal],
        prior:   float = PRIOR_MALICIOUS,
    ) -> float:
        log_odds = math.log(prior / (1.0 - prior))
        category_hits: Dict[str, int] = {}

        for sig in sorted(signals, key=lambda s: s.strength.value, reverse=True):
            cat = cls._category(sig.key)
            n   = category_hits.get(cat, 0)
            dampening = cls.DAMPENING_FACTOR ** n
            category_hits[cat] = n + 1

            lr      = cls._likelihood_ratio(sig)
            log_lr  = math.log(lr)
            log_odds += log_lr * dampening

        return 1.0 / (1.0 + math.exp(-log_odds))

    @staticmethod
    def _likelihood_ratio(sig: EvidenceSignal) -> float:
        lr = {
            SignalStrength.WEAK:       2.0,
            SignalStrength.MODERATE:   4.0,
            SignalStrength.STRONG:    10.0,
            SignalStrength.DEFINITIVE: 50.0,
        }[sig.strength]
        return lr if sig.positive else (1.0 / lr)

    @classmethod
    def probability_to_score(cls, probability: float) -> int:
        """
        v9.0 calibration: The Bayesian combiner alone caps at 97 to prevent
        a 100/100 score from probabilistic inference. The final score can
        still reach 100 if hard rules mandate it (e.g. KNOWN_BAD_HASH).
        This avoids inflated scores from moderate-but-corroborating evidence.
        """
        # Apply a soft ceiling so Bayesian inference alone can't reach 100.
        # Multiple DEFINITIVE signals can reach ~97; 100 requires hard rule override.
        capped = min(probability, 0.97)
        return int(round(min(max(capped * 100.0, 0.0), 100.0)))


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 12 — HARD RULES ENGINE
# ══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class HardRule:
    name:               str
    condition:          Callable[[AnalysisContext], bool]
    min_score:          int
    min_classification: Classification
    flag:               str
    reason:             str
    severity:           RiskLevel = RiskLevel.HIGH


def _build_hard_rules() -> Tuple[HardRule, ...]:
    return (
        HardRule(
            name="KNOWN_BAD_HASH",
            condition=lambda ctx: ctx.identity.is_known_bad,
            min_score=100, min_classification=Classification.MALICIOUS,
            flag="KNOWN_BAD_HASH",
            reason="File hash matches known malware — automatic conviction",
            severity=RiskLevel.CRITICAL,
        ),
        HardRule(
            name="C2_ACTIVE",
            condition=lambda ctx: ctx.network.c2_likelihood > 80.0,
            min_score=75, min_classification=Classification.MALICIOUS,
            flag="C2_COMMAND_CONTROL",
            reason="High-confidence C2 communication detected",
            severity=RiskLevel.CRITICAL,
        ),
        # v7.0: BEACONING downgraded — alone it is suspicious, not malicious.
        HardRule(
            name="BEACONING",
            condition=lambda ctx: (
                ctx.network.beaconing_detected
                and not ctx.identity.publisher_trusted
            ),
            min_score=55, min_classification=Classification.SUSPICIOUS,
            flag="BEACONING_PATTERN",
            reason="Regular beaconing interval detected — investigate further",
            severity=RiskLevel.HIGH,
        ),
        # v7.0: chain_risk threshold raised from 50 -> 65
        HardRule(
            name="INJECTION_CHAIN",
            condition=lambda ctx: ctx.chain_risk_score >= 65,
            min_score=65, min_classification=Classification.MALICIOUS,
            flag="INJECTION_CHAIN_DETECTED",
            reason="Suspicious API injection chain detected",
            severity=RiskLevel.HIGH,
        ),
        HardRule(
            name="SYSTEM_PROCESS_C2",
            condition=lambda ctx: (ctx.identity.is_system_process
                                   and ctx.network.c2_likelihood > 50.0),
            min_score=85, min_classification=Classification.MALICIOUS,
            flag="SYSTEM_PROCESS_C2_CONTACT",
            reason="Trusted system process contacting C2 — severe compromise",
            severity=RiskLevel.CRITICAL,
        ),
        HardRule(
            name="UNSIGNED_SYSTEM_FILE",
            condition=lambda ctx: (ctx.identity.is_system_process
                                   and not ctx.identity.is_signed),
            min_score=40, min_classification=Classification.SUSPICIOUS,
            flag="UNSIGNED_SYSTEM_FILE",
            reason="System file without valid digital signature",
            severity=RiskLevel.HIGH,
        ),
        # v7.0: whitelisted_ratio guard raised from 0.60 -> 0.70
        HardRule(
            name="EXCESSIVE_NETWORK",
            condition=lambda ctx: (
                not ctx.identity.is_system_process
                and ctx.network.total_connections > 100
                and ctx.network.whitelisted_ratio < 0.70
            ),
            min_score=45, min_classification=Classification.SUSPICIOUS,
            flag="EXCESSIVE_NETWORK_ACTIVITY",
            reason="Excessive external connections to non-whitelisted hosts",
            severity=RiskLevel.HIGH,
        ),
        HardRule(
            name="MULTI_SIGNAL",
            condition=lambda ctx: (
                ctx.dangerous_api_count >= 2
                and ctx.network.c2_likelihood > 30.0
                and (ctx.string_likely_obfusc or ctx.pe_entropy > 7.0)
            ),
            min_score=55, min_classification=Classification.SUSPICIOUS,
            flag="MULTI_SIGNAL_CONVERGENCE",
            reason="Injection APIs + network + obfuscation converging",
            severity=RiskLevel.HIGH,
        ),
    )


HARD_RULES: Tuple[HardRule, ...] = _build_hard_rules()


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 13 — CONTEXT BUILDER
# ══════════════════════════════════════════════════════════════════════════════

_SYSTEM_NAMES: FrozenSet[str] = frozenset({
    "notepad.exe", "mspaint.exe", "calc.exe", "wordpad.exe", "explorer.exe",
    "taskmgr.exe", "cmd.exe", "powershell.exe", "svchost.exe", "lsass.exe",
    "services.exe", "winlogon.exe", "kernel32.dll", "kernelbase.dll",
    "ntdll.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll",
})

_SYSTEM_PATHS: Tuple[str, ...] = (
    r"windows\system32",
    r"windows\syswow64",
    r"windows\winsxs",
    r"program files\windows",
)


class ContextBuilder:
    def __init__(
        self,
        reputation_store: ReputationStore,
        api_db:           type = APIDatabase,
        net_analyzer:     type = NetworkAnalyzer,
        section_analyzer: type = PESectionAnalyzer,
    ) -> None:
        self._rep = reputation_store
        self._api = api_db
        self._net = net_analyzer
        self._sec = section_analyzer

    def build(self, req: AnalysisRequest) -> AnalysisContext:
        fi   = req.file_info
        pe   = req.pe_analysis
        iocs = req.iocs

        identity = self._build_identity(fi, pe)

        # API analysis
        raw_apis = [str(a) for a in (iocs.get("apis") or [])]
        api_hits = tuple(self._api.classify(a) for a in raw_apis)
        tier_counts: Dict[str, int] = {
            "safe": 0, "elevated": 0, "dangerous": 0, "critical": 0
        }
        for hit in api_hits:
            tier_counts[hit.tier.name.lower()] = (
                tier_counts.get(hit.tier.name.lower(), 0) + 1
            )

        # Incorporate tiered data from pe_parser
        tiered = pe.get("suspicious_indicators_tiered") or {}
        if tiered:
            for tier_name in ("dangerous", "critical"):
                items = tiered.get(tier_name, [])
                if items:
                    tier_counts[tier_name] = max(
                        tier_counts.get(tier_name, 0), len(items))

        # Network
        domains_detailed = iocs.get("domains_detailed") or []
        ips              = iocs.get("ips") or []
        network = self._net.analyze(domains_detailed, ips)

        # Sections
        sections_raw = pe.get("sections") or []
        sections     = self._sec.analyze(sections_raw)

        # Entropy
        pe_entropy = float(
            fi.get("entropy")
            or pe.get("pe_validation", {}).get("entropy")
            or 0.0
        )

        # PE structure
        peval    = fi.get("pe_validation") or pe.get("pe_validation") or {}
        pe_ok    = bool(peval.get("is_valid_pe", pe.get("structure_consistent", True)))
        is_pe    = bool(fi.get("is_pe", pe.get("is_pe", False)))

        # Invalid PE signal: v7.0 — only fires when claims to be PE but isn't
        pe_structure_ok = True
        if is_pe and not pe_ok:
            pe_structure_ok = False

        # Strings
        sa                  = iocs.get("string_analysis") or {}
        string_likely_obfusc = bool(sa.get("likely_obfuscated", False))

        # v10.2: PowerShell command strings, already extracted by
        # ioc_extractor.py's _RE_POWERSHELL (matches invocations carrying
        # known offensive-tradecraft flags), previously never reached the
        # scorer. Split into two confidence buckets: a Base64
        # "-enc"/"-encodedcommand" payload is a high-confidence indicator
        # rarely used by legitimate installers/deployment scripts; other
        # flags (-ExecutionPolicy Bypass, -WindowStyle Hidden, -NoProfile,
        # ...) are common in BOTH malicious loaders and ordinary enterprise
        # deployment tooling, so they are tracked separately and weighted
        # much more lightly.
        ps_cmds = iocs.get("powershell_commands") or []
        ps_encoded = False
        ps_other_suspicious = 0
        for cmd in ps_cmds:
            cl = str(cmd).lower()
            if "-enc" in cl or "-encodedcommand" in cl:
                ps_encoded = True
            else:
                ps_other_suspicious += 1

        # YARA
        yara_raw    = iocs.get("yara_matches") or []
        yara_names  = tuple(
            (m.get("rule_name") or str(m)) if isinstance(m, dict) else str(m)
            for m in yara_raw
        )
        yara_count  = len(yara_names)

        # Behavioral chains
        chains = self._build_chains(tier_counts, network, sections)

        chain_risk = sum(c.risk for c in chains)

        # Timeline (stub — no real events in static analysis)
        timeline: Tuple[Dict[str, Any], ...] = ()

        # v10.0: embedded-PE (polyglot dropper) and overlay data were already
        # computed upstream (file_analyzer.py / pe_parser.py) but never
        # reached the scoring engine. Wire them in as additional evidence.
        embedded_pe_info = fi.get("embedded_pe") or {}
        has_embedded_pe  = bool(embedded_pe_info.get("found", False))

        overlay_info    = pe.get("overlay") or {}
        overlay_present = bool(overlay_info.get("present", False))
        overlay_size    = int(overlay_info.get("size", 0) or 0)
        overlay_entropy = float(overlay_info.get("entropy", 0.0) or 0.0)

        return AnalysisContext(
            identity                    = identity,
            api_hits                    = api_hits,
            api_tier_counts             = tier_counts,
            behavioral_chains           = chains,
            chain_risk_score            = chain_risk,
            network                     = network,
            sections                    = sections,
            string_likely_obfusc        = string_likely_obfusc,
            pe_entropy                  = pe_entropy,
            pe_structure_ok             = pe_structure_ok,
            yara_match_count            = yara_count,
            yara_match_names            = yara_names,
            event_timeline              = timeline,
            system_has_network_activity = network.total_connections > 0,
            system_has_injection_behavior = tier_counts.get("critical", 0) > 0,
            system_has_section_anomaly  = sections.anomaly_count > 0,
            has_embedded_pe              = has_embedded_pe,
            overlay_present              = overlay_present,
            overlay_size                 = overlay_size,
            overlay_entropy              = overlay_entropy,
            powershell_encoded_command       = ps_encoded,
            powershell_suspicious_flag_count = ps_other_suspicious,
        )

    def _build_identity(
        self, fi: Dict[str, Any], pe: Dict[str, Any]
    ) -> FileIdentity:
        fname  = str(fi.get("name") or "")
        fpath  = str(fi.get("path") or "")
        fsize  = int(fi.get("size") or 0)
        is_pe  = bool(fi.get("is_pe", False))

        hashes = fi.get("hashes") or {}
        sha256 = str(hashes.get("sha256") or "")
        md5    = str(hashes.get("md5")    or "")

        # Signature
        sig         = pe.get("signature") or {}
        is_signed   = bool(sig.get("is_signed",       False))
        sig_valid   = bool(sig.get("signature_valid", False))
        publisher   = str(sig.get("publisher",        ""))
        pub_norm    = publisher.lower().strip()
        pub_trusted = any(
            pub_norm == t or pub_norm.startswith(t)
            for t in _KNOWN_GOOD_PUBLISHERS
        )

        # PE metadata
        meta     = pe.get("pe_metadata") or {}
        is_dotnet = bool(
            meta.get("is_dotnet")
            or pe.get("is_dotnet")
            or any("mscoree" in str(i).lower() for i in (pe.get("imports") or []))
        )

        fname_lower = fname.lower()
        is_wl_name  = fname_lower in _SYSTEM_NAMES
        fpath_lower = fpath.lower().replace("/", "\\")
        is_sys_path = any(p in fpath_lower for p in _SYSTEM_PATHS)

        # Reputation
        rep_status, rep_conf, _ = self._rep.lookup(sha256)

        # Entropy profile
        peval  = fi.get("pe_validation") or pe.get("pe_validation") or {}
        entr   = float(fi.get("entropy") or peval.get("entropy") or 0.0)
        entr_ok = (entr < 7.2) or (entr == 0.0)

        # Filename pattern
        if not pub_trusted:
            for pat in _KNOWN_GOOD_FILENAME_PATTERNS:
                if fname_lower.startswith(pat):
                    pub_trusted = True
                    break

        # v10.0: installer-framework fingerprint (NSIS/InnoSetup/MSI/...),
        # detected structurally by file_analyzer.py from header signatures
        # near the start of the file. This is independent of filename and
        # publisher claims, so it is combined with them rather than
        # replacing them.
        installer_framework = fi.get("installer_type") or None
        bundler_type = fi.get("bundler_type") or None

        return FileIdentity(
            file_name             = fname,
            file_path             = fpath,
            sha256                = sha256,
            md5                   = md5,
            file_size              = fsize,
            is_pe                 = is_pe,
            is_dotnet             = is_dotnet,
            is_whitelisted_name   = is_wl_name,
            is_system_path        = is_sys_path,
            is_signed             = is_signed,
            signature_valid       = sig_valid,
            publisher             = publisher,
            reputation_status     = rep_status,
            reputation_confidence = rep_conf,
            entropy_profile_ok    = entr_ok,
            publisher_trusted     = pub_trusted,
            installer_framework   = installer_framework,
            bundler_type          = bundler_type,
        )

    @staticmethod
    def _build_chains(
        tier_counts: Dict[str, int],
        network:     NetworkProfile,
        sections:    SectionProfile,
    ) -> Tuple[BehavioralChain, ...]:
        chains: List[BehavioralChain] = []

        crit  = tier_counts.get("critical",  0)
        dang  = tier_counts.get("dangerous", 0)
        has_c2 = network.c2_likelihood > 40.0

        if crit > 0 and dang > 0:
            ratio = min((crit + dang) / 5.0, 1.0)
            chains.append(BehavioralChain(
                name        = "injection_chain",
                description = "Process injection / hollowing API sequence",
                risk        = 60 + int(ratio * 20),
                match_ratio = ratio,
            ))

        if (dang >= 2 or crit > 0) and has_c2:
            chains.append(BehavioralChain(
                name        = "lateral_movement_chain",
                description = "Process manipulation combined with C2 communication",
                risk        = 55,
                match_ratio = 0.7,
            ))

        if sections.anomaly_count >= 2 and sections.section_risk_score > 20:
            chains.append(BehavioralChain(
                name        = "evasion_chain",
                description = "Multiple PE section anomalies suggesting evasion",
                risk        = 35,
                match_ratio = min(sections.anomaly_count / 4.0, 1.0),
            ))

        return tuple(chains)


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 14 — EVIDENCE ASSEMBLER
# ══════════════════════════════════════════════════════════════════════════════

class EvidenceAssembler:
    def __init__(self, weights: AdaptiveWeightDB) -> None:
        self._w = weights

    def assemble(self, ctx: AnalysisContext) -> List[EvidenceSignal]:
        sigs: List[EvidenceSignal] = []
        self._api_signals(ctx, sigs)
        self._entropy_signals(ctx, sigs)
        self._network_signals(ctx, sigs)
        self._pe_section_signals(ctx, sigs)
        self._string_signals(ctx, sigs)
        self._identity_signals(ctx, sigs)
        self._chain_signals(ctx, sigs)
        self._yara_signals(ctx, sigs)
        self._timeline_signals(ctx, sigs)
        self._installer_and_overlay_signals(ctx, sigs)
        return sigs

    # ── API ───────────────────────────────────────────────────────────────────
    def _api_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        tc = ctx.api_tier_counts
        crit = tc.get("critical",  0)
        dang = tc.get("dangerous", 0)
        elev = tc.get("elevated",  0)

        if crit >= 2:
            sigs.append(EvidenceSignal(
                "critical_api_multi",
                f"{crit} critical-tier process injection APIs",
                SignalStrength.DEFINITIVE, True))
        elif crit == 1:
            sigs.append(EvidenceSignal(
                "critical_api",
                "Critical-tier API present (process injection)",
                SignalStrength.STRONG, True))

        # v10.4: distinguish genuine process/memory-manipulation primitives
        # from routine installer/service/file housekeeping calls that
        # happen to share the DANGEROUS risk tier (see
        # _DANGEROUS_INJECTION_SUBSET comment above APIDatabase._DANGEROUS
        # for the full justification and the validation finding that
        # motivated this).
        dang_injection = sum(
            1 for h in ctx.api_hits
            if h.tier == APIRiskTier.DANGEROUS
            and h.normalized in APIDatabase._DANGEROUS_INJECTION_SUBSET
        )
        dang_housekeeping = dang - dang_injection

        if dang_injection >= 2:
            sigs.append(EvidenceSignal(
                "dangerous_api_multi",
                f"{dang_injection} dangerous-tier process-injection "
                f"primitives co-occurring",
                SignalStrength.STRONG, True))
        elif dang_injection == 1:
            if dang_housekeeping >= 1:
                sigs.append(EvidenceSignal(
                    "dangerous_api_mixed",
                    "1 process-injection primitive combined with "
                    "installer/service housekeeping APIs",
                    SignalStrength.MODERATE, True))
            else:
                sigs.append(EvidenceSignal(
                    "dangerous_api_single",
                    "Single dangerous-tier process-injection primitive",
                    SignalStrength.WEAK, True))
        elif dang_housekeeping >= 1:
            # Any number of housekeeping-only calls (CreateServiceW,
            # RegSetValueExW, CreateFileW, ...) with NO injection-adjacent
            # API present at all — routine for installers/driver packages/
            # admin tools regardless of count, so this stays WEAK no matter
            # how many housekeeping calls occur.
            sigs.append(EvidenceSignal(
                "dangerous_api_housekeeping",
                f"{dang_housekeeping} installer/service/file "
                f"housekeeping API(s), no process-injection primitive "
                f"present",
                SignalStrength.WEAK, True))

        if elev > 5:
            sigs.append(EvidenceSignal(
                "elevated_api",
                f"{elev} elevated-tier APIs (network/debug calls)",
                SignalStrength.WEAK, True))

        # v10.4 NEW: DPAPI credential-store access (CryptUnprotectData) is
        # the single most defining behavioral signature of a credential
        # stealer (RedLine, Lumma, AgentTesla, Azorult, LokiBot all use
        # it) — but on its own it landed in the generic `elevated_api`
        # bucket, which requires >5 co-occurring elevated-tier calls to
        # fire. Real stealer samples in validation typically make only
        # 3-5 elevated calls total (DPAPI + a couple of network calls),
        # so the signal was structurally unreachable for this category.
        # Give it a dedicated signal instead, tiered by whether an
        # outbound network channel is also present (DPAPI decrypt +
        # ability to exfiltrate is meaningfully stronger evidence than
        # DPAPI decrypt alone — many legitimate apps call
        # CryptUnprotectData with no network channel at all, e.g. a local
        # password manager).
        has_dpapi = any(
            h.normalized == "cryptunprotectdata" for h in ctx.api_hits
        )
        has_net_channel = any(
            h.normalized in (
                "internetopena", "internetopenw", "internetconnecta",
                "internetconnectw", "httpsendrequesta", "httpsendrequestwa",
                "winhttpopenw", "winhttpsendrequest", "wsasocketa",
                "wsasocketw", "socket", "connect",
            ) for h in ctx.api_hits
        )
        if has_dpapi and has_net_channel:
            sigs.append(EvidenceSignal(
                "credential_theft_pattern",
                "DPAPI credential-store decryption combined with an "
                "outbound network channel (stealer exfiltration pattern)",
                SignalStrength.MODERATE, True))
        elif has_dpapi:
            sigs.append(EvidenceSignal(
                "credential_store_access",
                "DPAPI credential-store decryption with no observed "
                "network channel",
                SignalStrength.WEAK, True))

        total_imports = sum(tc.values())
        if ctx.identity.is_pe and total_imports < 5 and total_imports > 0:
            sigs.append(EvidenceSignal(
                "low_import_count",
                f"Very low import count ({total_imports}) — possible import obfuscation",
                SignalStrength.WEAK, True))

        if ctx.identity.is_dotnet:
            sigs.append(EvidenceSignal(
                "dotnet_managed_binary",
                ".NET managed binary — native API risks are reduced",
                SignalStrength.WEAK, False))

    # ── Entropy ───────────────────────────────────────────────────────────────
    def _entropy_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        e = ctx.pe_entropy
        if e >= 7.5:
            sigs.append(EvidenceSignal(
                "very_high_entropy",
                f"File entropy critically high ({e:.3f}) — strong packing/encryption indicator",
                SignalStrength.STRONG, True))
        elif e >= 7.2:
            sigs.append(EvidenceSignal(
                "heavily_packed",
                f"File entropy high ({e:.3f}) — likely packed",
                SignalStrength.MODERATE, True))
        elif e >= 6.8:
            sigs.append(EvidenceSignal(
                "elevated_entropy",
                f"File entropy somewhat elevated ({e:.3f}) — possible compression",
                SignalStrength.WEAK, True))
        elif 0 < e < 4.0 and ctx.identity.is_pe:
            sigs.append(EvidenceSignal(
                "low_entropy",
                f"File entropy very low ({e:.3f}) — consistent with unobfuscated code",
                SignalStrength.WEAK, False))

    # ── Network ───────────────────────────────────────────────────────────────
    def _network_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        net = ctx.network
        total = net.total_connections
        wl    = net.whitelisted_ratio

        if net.dga_probability > 65.0:  # v7.0: threshold raised
            sigs.append(EvidenceSignal(
                "dga_detected",
                f"DGA-like domain patterns detected ({net.dga_probability:.0f}%)",
                SignalStrength.STRONG, True))

        if net.c2_likelihood > 60.0:
            sigs.append(EvidenceSignal(
                "c2_active",
                f"Confirmed C2 contact likelihood ({net.c2_likelihood:.0f}%)",
                SignalStrength.DEFINITIVE, True))
        elif net.c2_likelihood > 30.0:
            sigs.append(EvidenceSignal(
                "c2_possible",
                f"Possible C2 contact ({net.c2_likelihood:.0f}% likelihood)",
                SignalStrength.MODERATE, True))

        if total == 0:
            pass
        elif total > 50 and wl >= 0.80:
            sigs.append(EvidenceSignal(
                "known_good_network",
                f"Large network footprint ({total} connections) — predominantly whitelisted",
                SignalStrength.MODERATE, False))
        elif total > 100 and wl < 0.50:
            sigs.append(EvidenceSignal(
                "massive_network",
                f"Massive network footprint ({total} connections) with low whitelist ratio",
                SignalStrength.STRONG, True))
        elif total > 40 and wl < 0.60:
            sigs.append(EvidenceSignal(
                "high_network",
                f"High network footprint ({total} connections)",
                SignalStrength.MODERATE, True))
        elif total > 8:
            sigs.append(EvidenceSignal(
                "moderate_network",
                f"Moderate network footprint ({total} connections)",
                SignalStrength.WEAK, True))

    # ── PE Sections ───────────────────────────────────────────────────────────
    def _pe_section_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        sec = ctx.sections

        if not ctx.pe_structure_ok and ctx.identity.is_pe:
            sigs.append(EvidenceSignal(
                "invalid_pe",
                "PE file claims MZ header but has broken internal structure",
                SignalStrength.STRONG, True))

        if sec.suspicious_names:
            sigs.append(EvidenceSignal(
                "packer_section_names",
                f"Known packer section name(s): {[s['name'] for s in sec.suspicious_names[:3]]}",
                SignalStrength.MODERATE, True))

        if sec.executable_writable:
            sigs.append(EvidenceSignal(
                "exec_writable_section",
                f"Executable + writable section(s) detected ({len(sec.executable_writable)})",
                SignalStrength.MODERATE, True))   # v7.0: was STRONG

        # v7.0: only fire if MORE than one hi-entropy section, or packer-named
        hi = sec.high_entropy_sections
        if len(hi) > 1:
            sigs.append(EvidenceSignal(
                "high_entropy_sections",
                f"Multiple high-entropy sections ({len(hi)}) — strong packing indicator",
                SignalStrength.STRONG, True))
        elif len(hi) == 1:
            name = hi[0].get("name", "")
            if any(p in name for p in PESectionAnalyzer._PACKER_NAMES):
                sigs.append(EvidenceSignal(
                    "high_entropy_sections",
                    f"High-entropy section with packer name '{name}'",
                    SignalStrength.MODERATE, True))
            # single hi-entropy section with generic name → only weak signal
            else:
                sigs.append(EvidenceSignal(
                    "high_entropy_sections",
                    f"Single high-entropy section ('{name}') — possible compressed resource",
                    SignalStrength.WEAK, True))

    # ── Strings ───────────────────────────────────────────────────────────────
    def _string_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        if ctx.string_likely_obfusc:
            sigs.append(EvidenceSignal(
                "obfuscated_strings",
                "String corpus shows signs of obfuscation",
                SignalStrength.MODERATE, True))

    # ── Identity ──────────────────────────────────────────────────────────────
    def _identity_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        ident = ctx.identity

        if ident.is_known_good:
            sigs.append(EvidenceSignal(
                "known_good_identity",
                "File hash is in the known-good database",
                SignalStrength.DEFINITIVE, False))

        # v10.5 CRITICAL FIX: a valid signature is evidence about WHO
        # published the file, not evidence about what THIS specific copy
        # of the file currently does. Stolen/leaked code-signing
        # certificates and supply-chain compromises (a well-documented,
        # real-world attack pattern) mean a signature must never be
        # allowed to substantially cancel out independently-confirmed
        # evidence of compromise. Found via validation: a file with a
        # genuine YARA match on an APT-implant rule AND a 3-primitive
        # process-injection chain (VirtualAllocEx+WriteProcessMemory+
        # CreateRemoteThread) scored only 34/BENIGN — the unconditional
        # STRONG negative "signed_trusted" signal was nearly cancelling
        # out two STRONG positive malicious signals via the Bayesian
        # combiner. TrustEvaluator's CERT_TRUSTED tier already correctly
        # withholds the trust bonus when yara_count > 0; this signal had
        # no equivalent guard at all. See
        # PHASE3_FALSE_NEGATIVE_REPORT.md for the full root-cause writeup.
        has_confirmed_compromise = (
            ctx.yara_match_count > 0
            or ctx.api_tier_counts.get("critical", 0) > 0
            or ctx.has_c2_contact
        )
        if ident.publisher_trusted and not has_confirmed_compromise:
            sigs.append(EvidenceSignal(
                "signed_trusted",
                f"Signed by trusted publisher: {ident.publisher or 'known-good pattern'}",
                SignalStrength.STRONG, False))
        elif ident.is_signed and ident.signature_valid and not has_confirmed_compromise:
            sigs.append(EvidenceSignal(
                "signed_valid",
                "Valid digital signature present",
                SignalStrength.MODERATE, False))

        if ident.entropy_profile_ok and ident.is_pe:
            sigs.append(EvidenceSignal(
                "normal_entropy_profile",
                "Entropy profile consistent with typical PE executables",
                SignalStrength.WEAK, False))

    # ── Chains ────────────────────────────────────────────────────────────────
    def _chain_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        for chain in ctx.behavioral_chains:
            strength = (
                SignalStrength.DEFINITIVE if chain.risk >= 75 else
                SignalStrength.STRONG     if chain.risk >= 55 else
                SignalStrength.MODERATE   if chain.risk >= 35 else
                SignalStrength.WEAK
            )
            sigs.append(EvidenceSignal(
                f"chain_{chain.name}",
                f"Behavioural chain: {chain.description} (risk={chain.risk})",
                strength, True))

    # ── YARA ──────────────────────────────────────────────────────────────────
    def _yara_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        n = ctx.yara_match_count
        if n == 0:
            return
        top = list(ctx.yara_match_names[:3])
        if n >= 3:
            sigs.append(EvidenceSignal(
                "yara_multi_match",
                f"YARA: {n} rules triggered ({', '.join(top)}{'...' if n>3 else ''})",
                SignalStrength.DEFINITIVE, True))
        elif n == 2:
            sigs.append(EvidenceSignal(
                "yara_double_match",
                f"YARA: 2 rules triggered ({', '.join(top)})",
                SignalStrength.STRONG, True))
        else:
            sigs.append(EvidenceSignal(
                "yara_single_match",
                f"YARA: 1 rule triggered ({top[0] if top else 'unknown'})",
                SignalStrength.STRONG, True))

    # ── Timeline ──────────────────────────────────────────────────────────────
    def _timeline_signals(self, ctx: AnalysisContext, sigs: List[EvidenceSignal]) -> None:
        if not ctx.event_timeline:
            return
        stages: Set[str] = set()
        for ev in ctx.event_timeline:
            s = ev.get("stage")
            if s:
                stages.add(s)
        ATTACK = {"recon", "persistence", "lateral_movement",
                  "exfiltration", "c2_contact"}
        matched = stages & ATTACK
        if len(matched) >= 3:
            sigs.append(EvidenceSignal(
                "multi_stage_attack",
                f"Timeline: {len(matched)} attack stages detected",
                SignalStrength.DEFINITIVE, True))
        elif matched:
            sigs.append(EvidenceSignal(
                "attack_stage_detected",
                f"Timeline: attack stage(s) {', '.join(sorted(matched))}",
                SignalStrength.MODERATE, True))

    # ── Installer framework / embedded-PE / overlay (v10.0 NEW) ────────────────
    def _installer_and_overlay_signals(
        self, ctx: AnalysisContext, sigs: List[EvidenceSignal]
    ) -> None:
        """
        PART 2 (FP reduction): a recognised installer-framework header
        (NSIS/InnoSetup/MSI/InstallShield/...) is weak, non-exclusive,
        benign evidence — it only nudges the score down and is always
        combined with other independent evidence (signature, network,
        entropy, dangerous-API count) elsewhere in the pipeline. It never
        suppresses a hard rule or a YARA/C2 match by itself.

        PART 3 (FN reduction): two signals that were computed upstream
        (file_analyzer.py, pe_parser.py) but previously never reached the
        scoring engine:
          - embedded PE (polyglot/dropper) inside a non-PE container file
          - large, high-entropy overlay data with NO installer-framework
            fingerprint to explain it (installers legitimately carry
            large compressed/encrypted overlays; unexplained overlays on
            plain executables are a known carrier technique for
            self-extracting droppers and appended payloads).
        Overlay evidence alone is capped at MODERATE strength and is
        actively suppressed when an installer framework is present, so
        "overlay alone" can never drive a MALICIOUS verdict — consistent
        with the requirement that overlay presence never convicts alone.
        """
        ident = ctx.identity

        # Evidence-based installer fingerprint. Gated on a plausible
        # installer file size to reduce the (small) risk of a dropper
        # forging installer-header bytes to farm trust.
        if ident.installer_framework and ident.file_size >= 150_000:
            sigs.append(EvidenceSignal(
                "known_installer_framework",
                f"Recognised installer framework header: {ident.installer_framework}",
                SignalStrength.WEAK, False))

        # Polyglot / dropper indicator: a non-PE container carrying a
        # structurally valid embedded MZ/PE payload.
        if ctx.has_embedded_pe and not ident.is_pe:
            sigs.append(EvidenceSignal(
                "embedded_pe_dropper",
                "Non-executable container carries an embedded MZ/PE payload",
                SignalStrength.STRONG, True))

        if (ctx.overlay_present
                and ctx.overlay_entropy >= 7.5
                and ctx.overlay_size >= 51_200          # 50KB
                and not ident.installer_framework
                and not ident.bundler_type):
            sigs.append(EvidenceSignal(
                "unexplained_high_entropy_overlay",
                f"Large high-entropy overlay ({ctx.overlay_size // 1024}KB, "
                f"entropy={ctx.overlay_entropy:.2f}) with no installer "
                f"framework to account for it",
                SignalStrength.MODERATE, True))

        # v10.2 NEW — PowerShell offensive-tradecraft indicators (LOLBin /
        # "PowerShell abuse" per PART 3). Two confidence tiers:
        #   - a Base64 "-enc"/"-encodedcommand" payload is a high-confidence
        #     indicator: legitimate installers and deployment scripts very
        #     rarely need to obfuscate their own command line this way.
        #   - other suspicious flags (-ExecutionPolicy Bypass, -WindowStyle
        #     Hidden, -NoProfile, ...) are common in BOTH malicious loaders
        #     AND ordinary enterprise deployment tooling (many legitimate
        #     installers shell out to "powershell -ExecutionPolicy Bypass
        #     -File setup.ps1"), so these alone stay WEAK and only add up
        #     when several appear together.
        if ctx.powershell_encoded_command:
            sigs.append(EvidenceSignal(
                "powershell_encoded_command",
                "PowerShell invocation with Base64-encoded command "
                "(-enc/-encodedcommand)",
                SignalStrength.STRONG, True))
        elif ctx.powershell_suspicious_flag_count >= 2:
            sigs.append(EvidenceSignal(
                "powershell_suspicious_flags",
                f"PowerShell invocation(s) combining "
                f"{ctx.powershell_suspicious_flag_count} offensive-tradecraft "
                f"flags (bypass/hidden/noprofile/...)",
                SignalStrength.WEAK, True))


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 15 — CONFIDENCE CALCULATOR  (v7.1: calibrated)
# ══════════════════════════════════════════════════════════════════════════════

class ConfidenceCalculator:
    @staticmethod
    def calculate(
        score:          int,
        signals:        List[EvidenceSignal],
        ctx:            AnalysisContext,
        hard_triggered: List[str],
    ) -> float:
        if not signals:
            return _CONFIDENCE_LOW
        total_sigs   = len(signals)
        strong       = sum(1 for s in signals if s.positive and s.strength in
                           (SignalStrength.STRONG, SignalStrength.DEFINITIVE))
        strong_ratio = strong / total_sigs
        base         = 1.0 / (1.0 + math.exp(-0.08 * (score - 50)))
        quality_bonus = strong_ratio * 0.20
        hard_bonus    = min(len(hard_triggered) * 0.10, 0.25)
        chain_bonus   = min(len(ctx.behavioral_chains) * 0.07, 0.15)
        hash_bonus    = (0.20 if (ctx.identity.is_known_bad
                                   or ctx.identity.is_known_good) else 0.0)
        trust_penalty = (
            ctx.identity.trust_score * 0.15
            if score >= _SCORE_SUSPICIOUS and ctx.identity.trust_score > 0.5
            else 0.0
        )
        confidence = (base + quality_bonus + hard_bonus
                      + chain_bonus + hash_bonus - trust_penalty)

        # v9.0: calibrated caps/floors (enhanced realism)
        has_strong_evidence = (
            ctx.dangerous_api_count > 0
            or ctx.yara_match_count > 0
            or "KNOWN_BAD_HASH" in hard_triggered
        )

        # BENIGN with no strong evidence: cap at 0.72
        if not has_strong_evidence and confidence > 0.72:
            confidence = 0.72

        # MALICIOUS with both YARA and dangerous APIs: floor at 0.75
        if (score >= _SCORE_MALICIOUS
                and ctx.yara_match_count > 0
                and ctx.dangerous_api_count > 0
                and confidence < 0.75):
            confidence = 0.75

        # v9.0 NEW: Global realism caps — confidence should never hit 99%
        # unless we have a known-bad hash (ground truth).
        # Moderate malicious evidence (single YARA OR single API chain): cap 0.82
        # Strong malicious (YARA + dangerous APIs + C2): cap 0.90
        # Only KNOWN_BAD_HASH can reach > 0.93
        if "KNOWN_BAD_HASH" not in hard_triggered:
            # Determine evidence strength
            yara_count   = ctx.yara_match_count
            dang_count   = ctx.dangerous_api_count
            has_c2       = ctx.has_c2_contact
            chain_count  = len(ctx.behavioral_chains)
            converging   = sum([yara_count > 0, dang_count > 0, has_c2, chain_count > 0])

            if converging >= 3:
                # Multiple strong converging signals: cap at 0.90
                confidence = min(confidence, 0.90)
            elif converging == 2:
                # Two strong signals: cap at 0.84
                confidence = min(confidence, 0.84)
            elif converging == 1:
                # Single strong signal: cap at 0.78
                confidence = min(confidence, 0.78)
            else:
                # Weak/no direct signals: cap at 0.72
                confidence = min(confidence, 0.72)

        return max(0.10, min(0.94, confidence))


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 16 — THREAT INTEL ADAPTER
# ══════════════════════════════════════════════════════════════════════════════

class IThreatIntelFeed(ABC):
    @abstractmethod
    def enrich(self, sha256: str, domains: List[str],
               ips: List[str]) -> Dict[str, Any]:
        ...


class NullThreatIntelFeed(IThreatIntelFeed):
    def enrich(self, sha256: str, domains: List[str],
               ips: List[str]) -> Dict[str, Any]:
        return {}


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 17 — MAIN THREAT SCORER
# ══════════════════════════════════════════════════════════════════════════════

class ThreatScorer:
    """
    Score ceiling hierarchy (applied in order):
      1. known_good_identity cap  (20)  — trusted + no dangerous signals
      2. non_pe_clean_profile cap (25)  — non-PE with no YARA/C2 (v7.0 NEW)
      3. clean_profile cap        (35)  — no dangerous APIs/C2/YARA/bad sections
      4. Uncapped                       — full Bayesian score
    """

    def __init__(
        self,
        weights_db_path:    str = "weights_db.json",
        reputation_db_path: str = "reputation_db.json",
        threat_intel_feed:  Optional[IThreatIntelFeed] = None,
    ) -> None:
        self._weights     = AdaptiveWeightDB(weights_db_path)
        self._reputation  = ReputationStore(reputation_db_path)
        self._ctx_builder = ContextBuilder(self._reputation)
        self._assembler   = EvidenceAssembler(self._weights)
        self._combiner    = BayesianCombiner()
        self._plugins     = PluginRegistry()
        self._intel       = threat_intel_feed or NullThreatIntelFeed()
        logger.info(
            "ThreatScorer v7.1 | weights=%d | bad=%d | good=%d | system=%d",
            len(self._weights.weights),
            len(self._reputation._known_bad),
            len(self._reputation._known_good),
            len(self._reputation._known_system),
        )

    def register_plugin(self, plugin: IScoringPlugin) -> None:
        self._plugins.register(plugin)

    def score(
        self,
        file_info:     Optional[Dict[str, Any]] = None,
        pe_analysis:   Optional[Dict[str, Any]] = None,
        iocs:          Optional[Dict[str, Any]] = None,
        imports_count: int = 0,
    ) -> Dict[str, Any]:
        errors: List[str] = []

        try:
            req = AnalysisRequest.create(file_info, pe_analysis, iocs, imports_count)
        except Exception as exc:
            logger.error("AnalysisRequest failed: %s", exc, exc_info=True)
            return self._minimal_fallback(str(exc))

        try:
            sha256 = (req.file_info.get("hashes") or {}).get("sha256", "")
            domains = [d.get("domain", "")
                       for d in (req.iocs.get("domains_detailed") or [])]
            ips    = req.iocs.get("ips") or []
            intel  = self._intel.enrich(sha256, domains, ips)
            if intel.get("known_bad"):
                self._reputation.add_bad(sha256)
        except Exception as exc:
            errors.append(f"threat_intel_failed: {exc}")

        try:
            ctx = self._ctx_builder.build(req)
        except Exception as exc:
            logger.error("Context build failed: %s", exc, exc_info=True)
            return self._minimal_fallback(str(exc))

        try:
            signals = self._assembler.assemble(ctx)
        except Exception as exc:
            errors.append(f"evidence_assembly_partial: {exc}")
            signals = []

        try:
            plugin_raw, plugin_sigs, plugin_errs = self._plugins.evaluate(ctx)
            signals.extend(plugin_sigs)
            errors.extend(plugin_errs)
        except Exception as exc:
            errors.append(f"plugin_eval_failed: {exc}")
            plugin_raw = 0.0

        probability    = self._combiner.combine(signals)
        base_score     = self._combiner.probability_to_score(probability)
        plugin_contrib = min(int(plugin_raw), 20)
        combined_score = min(base_score + plugin_contrib, 100)

        # Hard rules
        hard_flags:    List[str]                 = []
        hard_reasons:  List[str]                 = []
        hard_min_score = 0
        hard_min_class: Optional[Classification] = None

        for rule in HARD_RULES:
            try:
                if rule.condition(ctx):
                    hard_flags.append(rule.flag)
                    hard_reasons.append(rule.reason)
                    if rule.min_score > hard_min_score:
                        hard_min_score = rule.min_score
                        hard_min_class = rule.min_classification
            except Exception as exc:
                errors.append(f"hard_rule_{rule.name}_error: {exc}")

        final_score = min(max(combined_score, hard_min_score), 100)

        # ── Score ceiling logic ───────────────────────────────────────────────
        is_positively_trusted = (
            (ctx.identity.is_known_good or ctx.identity.publisher_trusted)
            and ctx.dangerous_api_count == 0
            and ctx.yara_match_count    == 0
            and not ctx.has_c2_contact
            and not ctx.has_embedded_pe
            and not ctx.powershell_encoded_command
            and not hard_flags
        )
        if is_positively_trusted and final_score > _KNOWN_GOOD_SCORE_CAP:
            logger.info("Known-good cap: %d -> %d for %s",
                        final_score, _KNOWN_GOOD_SCORE_CAP,
                        ctx.identity.file_name)
            final_score = _KNOWN_GOOD_SCORE_CAP
            errors.append(f"score_capped_{_KNOWN_GOOD_SCORE_CAP}_known_good")

        # v7.0 NEW: non-PE clean-profile cap
        elif (not ctx.identity.is_pe
              and ctx.is_clean_profile
              and not hard_flags
              and final_score > _NON_PE_CLEAN_PROFILE_CAP):
            logger.info("Non-PE clean-profile cap: %d -> %d for %s",
                        final_score, _NON_PE_CLEAN_PROFILE_CAP,
                        ctx.identity.file_name)
            final_score = _NON_PE_CLEAN_PROFILE_CAP
            errors.append(f"score_capped_{_NON_PE_CLEAN_PROFILE_CAP}_non_pe_clean")

        elif ctx.is_clean_profile and not hard_flags:
            if final_score > _CLEAN_PROFILE_SCORE_CAP:
                logger.info("Clean-profile cap: %d -> %d for %s",
                            final_score, _CLEAN_PROFILE_SCORE_CAP,
                            ctx.identity.file_name)
                final_score = _CLEAN_PROFILE_SCORE_CAP
                errors.append(f"score_capped_{_CLEAN_PROFILE_SCORE_CAP}_clean_profile")

        # Classification
        base_class = (Classification.MALICIOUS  if final_score >= _SCORE_MALICIOUS  else
                      Classification.SUSPICIOUS if final_score >= _SCORE_SUSPICIOUS else
                      Classification.BENIGN)
        final_class = self._enforce_classification(base_class, hard_min_class)

        confidence = ConfidenceCalculator.calculate(
            final_score, signals, ctx, hard_flags)
        risk_level = self._risk_level(final_score, final_class)

        all_flags    = list(dict.fromkeys(
            hard_flags + [s.key.upper() for s in signals if s.positive]))
        explanations = self._build_explanations(
            final_score, confidence, ctx, signals, hard_reasons)

        result = ScoringResult(
            score          = final_score,
            classification = final_class,
            risk_level     = risk_level,
            confidence     = confidence,
            flags          = tuple(all_flags),
            explanations   = tuple(explanations),
            signals        = tuple(signals),
            context        = ctx.to_dict(),
            scoring_errors = tuple(errors),
        )
        logger.info(
            "Score=%d | %s | conf=%.2f | signals=%d | %s",
            result.score, result.classification.value,
            result.confidence, len(signals), ctx.identity.file_name,
        )
        return result.to_dict()

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _enforce_classification(
        base:       Classification,
        hard_floor: Optional[Classification],
    ) -> Classification:
        precedence = {
            Classification.BENIGN:     0,
            Classification.SUSPICIOUS: 1,
            Classification.MALICIOUS:  2,
            Classification.UNKNOWN:    -1,
        }
        if hard_floor is None or precedence[hard_floor] <= precedence[base]:
            return base
        return hard_floor

    @staticmethod
    def _risk_level(score: int, cls: Classification) -> RiskLevel:
        if cls == Classification.MALICIOUS:
            return RiskLevel.CRITICAL if score >= 85 else RiskLevel.HIGH
        if cls == Classification.SUSPICIOUS:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    @staticmethod
    def _build_explanations(
        score:        int,
        confidence:   float,
        ctx:          AnalysisContext,
        signals:      List[EvidenceSignal],
        hard_reasons: List[str],
    ) -> List[str]:
        conf_label = (
            "high certainty"     if confidence > _CONFIDENCE_HIGH   else
            "moderate certainty" if confidence > _CONFIDENCE_MEDIUM else
            "low certainty — manual review recommended"
        )
        net  = ctx.network
        expl = [
            f"Score: {score}/100 — Bayesian with correlation dampening "
            f"({len(signals)} signals, prior 5%)",
            f"Confidence: {confidence*100:.0f}% — {conf_label}",
            f"API: {sum(ctx.api_tier_counts.values())} total | "
            f"{ctx.api_tier_counts.get('dangerous',0)} dangerous | "
            f"{ctx.api_tier_counts.get('critical',0)} critical",
            f"Network: {net.profile_label} | {net.total_connections} connections | "
            f"C2={net.c2_likelihood:.0f}% | DGA={net.dga_probability:.0f}% | "
            f"Whitelisted={net.whitelisted_ratio*100:.0f}%",
            f"Identity: trust={ctx.identity.trust_score:.2f} | "
            f"dotnet={ctx.identity.is_dotnet} | "
            f"publisher_trusted={ctx.identity.publisher_trusted} | "
            f"signed={ctx.identity.is_signed}",
            f"PE entropy: {ctx.pe_entropy:.2f}",
        ]
        if ctx.is_clean_profile:
            expl.append(
                "Clean profile: no dangerous APIs, no C2, no YARA, "
                "no suspicious PE sections — score capped below suspicious threshold"
            )
        # v10.5: explicit callout when a signature/publisher-trust claim
        # exists but did NOT reduce the score, because independently-
        # confirmed compromise evidence (YARA match / injection-tier API /
        # confirmed C2) overrides it. Without this, an analyst looking at
        # "signed=True, publisher_trusted=True" next to a MALICIOUS verdict
        # could reasonably wonder whether the trust signal was even
        # considered — this makes the override explicit rather than silent.
        if ((ctx.identity.publisher_trusted or
             (ctx.identity.is_signed and ctx.identity.signature_valid))
                and (ctx.yara_match_count > 0
                     or ctx.api_tier_counts.get("critical", 0) > 0
                     or ctx.has_c2_contact)):
            expl.append(
                "Signature/publisher-trust claim present but NOT applied: "
                "independently-confirmed compromise evidence (YARA match "
                "and/or process-injection API and/or active C2) overrides "
                "a signature, since a valid signature only proves who "
                "published the file, not what this specific copy "
                "currently does (stolen/leaked signing certificates and "
                "supply-chain compromises are a documented real-world "
                "attack pattern)"
            )
        if hard_reasons:
            expl.append("Hard rules: " + " | ".join(hard_reasons))
        for sig in signals:
            if sig.positive and sig.strength in (
                    SignalStrength.STRONG, SignalStrength.DEFINITIVE):
                expl.append(f"[{sig.strength.name}] {sig.label}")
        for c in ctx.behavioral_chains:
            expl.append(f"Chain '{c.name}': {c.description} (risk={c.risk})")
        if ctx.event_timeline:
            expl.append(f"Timeline: {len(ctx.event_timeline)} events")
        return expl

    def record_feedback(self, file_hash: str, predicted: str,
                        actual: str, signal_keys: List[str]) -> None:
        self._weights.record_feedback(file_hash, predicted, actual, signal_keys)

    @staticmethod
    def _minimal_fallback(error: str) -> Dict[str, Any]:
        logger.critical("ThreatScorer fallback: %s", error)
        return {
            "score":          -1,
            "classification": Classification.UNKNOWN.value,
            "risk_level":     RiskLevel.MEDIUM.value,
            "verdict":        "Unknown — scoring failed",
            "confidence":     0.10,
            "flags":          ["SCORING_FAILED", "MANUAL_REVIEW_REQUIRED"],
            "explanations":   [
                "Automated scoring could not complete — manual review is mandatory",
                "Do NOT assume this file is safe",
                f"Error: {error}",
            ],
            "signals":        [],
            "context":        {"error": error},
            "scoring_errors": [error],
            "human_summary": {
                "verdict_sentence": "Scoring engine encountered an error. Manual review is mandatory.",
                "reasons":          ["Automated analysis could not complete successfully."],
                "context_note":     "Do not assume this file is safe based on this result.",
                "score":            -1,
                "verdict":          "Unknown",
                "classification":   Classification.UNKNOWN.value,
            },
        }


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 18 — PLUGINS
# ══════════════════════════════════════════════════════════════════════════════

class YaraBoostPlugin:
    """YARA + network correlation amplifier. Skips trusted files."""
    name    = "yara_network_correlation"
    weight  = 1.2
    enabled = True

    def score(self, ctx: AnalysisContext) -> Tuple[float, List[EvidenceSignal]]:
        if (ctx.yara_match_count > 0
                and ctx.network.total_connections > 0
                and not ctx.identity.is_known_good
                and not ctx.identity.publisher_trusted):
            return 15.0, [EvidenceSignal(
                "yara_network_correlation",
                f"YARA ({ctx.yara_match_count} rules) + "
                f"network ({ctx.network.total_connections} connections) corroborate",
                SignalStrength.STRONG, True,
            )]
        return 0.0, []


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 19 — FACTORY
# ══════════════════════════════════════════════════════════════════════════════

def build_default_scorer(
    weights_path:    str = "weights_db.json",
    reputation_path: str = "reputation_db.json",
    intel_feed:      Optional[IThreatIntelFeed] = None,
) -> ThreatScorer:
    scorer = ThreatScorer(weights_path, reputation_path, intel_feed)
    scorer.register_plugin(YaraBoostPlugin())
    return scorer