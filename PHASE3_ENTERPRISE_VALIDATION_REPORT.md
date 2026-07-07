# PHASE3_ENTERPRISE_VALIDATION_REPORT.md
### Accuracy & Validation — Final Enterprise-Grade Continuation

This report covers everything done in this continuation. It does not
repeat or restate the prior, already-accepted Phase 3 work (installer-
framework trust, embedded-PE propagation, `FRAMEWORK_TRUSTED` tier, the
overlay-entropy correlation fix, the `is_clean_profile` network/string
fix, the PowerShell/LOLBin signal, and the PyInstaller bundler fingerprint
are all assumed present and correct, per instruction) — see
`PHASE3_VALIDATION_REPORT.md`, `PHASE3_CALIBRATION_REPORT.md`,
`PHASE3_FALSE_POSITIVE_REPORT.md`, `PHASE3_FALSE_NEGATIVE_REPORT.md` for
that history.

---

## PART 1 — Large-scale accuracy validation

The validation dataset grew from 43 to **64 cases** in this continuation:

- **9 named enterprise vendor installers**: Microsoft Edge, Zoom, Office
  Click-to-Run, Visual Studio, NVIDIA, Intel, Adobe Creative Cloud, Docker
  Desktop, VirtualBox.
- **12 named malware families**, modeled from each family's well-
  documented, publicly-reported TTPs (vendor threat-intel writeups, MITRE
  ATT&CK) — **not from executed samples, downloaded binaries, or
  reproduced code**: RedLine, Lumma, AsyncRAT, AgentTesla, Remcos, Azorult,
  LokiBot, Qakbot, Emotet, NjRAT, DarkGate, and a signed-supply-chain-
  compromise scenario (added after the critical finding in Section 5).

**Why not real samples:** this environment has no general internet access
(egress restricted to package registries and GitHub — unchanged constraint
from every prior report in this series) and cannot legally or technically
fetch real malware samples or real vendor installers. Per the instruction
("if real samples cannot be executed, validate using their known static
characteristics... and documented behavior"), each family case models the
well-known high-level API/network/persistence *shape* that family is
publicly documented for — e.g. RedLine/Lumma/AgentTesla/Azorult/LokiBot are
all documented to use DPAPI (`CryptUnprotectData`) to decrypt saved browser
credentials; Qakbot is documented to use process injection plus lateral-
movement APIs; this is the same level of abstraction a detection engineer
uses when writing a YARA rule or EDR sigma rule from a public sandbox
report, not a reproduction of any actual code.

## PART 2 & 3 — False positive / false negative investigation

Full per-case audits are in `PHASE3_FALSE_POSITIVE_REPORT.md` (prior
findings) and below (this continuation's new findings).

### Finding A (FP) — `DANGEROUS_API_MULTI` conflated two risk profiles
- **Why it exists:** flag files making several dangerous-tier API calls,
  on the theory that co-occurrence of dangerous operations is more
  suspicious than any one alone.
- **When correct:** when the co-occurring calls are genuine process/memory-
  manipulation primitives (`VirtualAllocEx`+`WriteProcessMemory`+
  `CreateRemoteThread`, etc.) — this really is a strong injection-chain
  indicator.
- **When it FPs:** the DANGEROUS tier also contains routine installer/
  service/file housekeeping calls (`CreateServiceW`, `RegSetValueExW`,
  `CreateFileW`, ...). ANY non-trivial driver/hypervisor installer legitimately
  calls 4+ of these. The heuristic didn't distinguish, so
  `vendor_05_nvidia_driver_installer`, `vendor_08_docker_desktop_installer`,
  and `vendor_09_virtualbox_installer` scored 82-89/MALICIOUS purely from
  routine housekeeping calls.
- **Is the signal wrong or just weighted wrong?** **Structurally wrong** —
  it needed to distinguish *which* APIs co-occur, not just *how many*.
- **Fix:** split into `_DANGEROUS_INJECTION_SUBSET` (escalates to STRONG/
  MODERATE) vs. housekeeping-only (capped at WEAK regardless of count).
  Verified NOT to weaken genuine detections: Qakbot, AsyncRAT, the
  reflective-loader case, and the shellcode-stager case all still contain
  ≥1 genuine injection primitive and are unaffected (see regression test
  `TestDangerousAPIInjectionVsHousekeepingSplit::test_two_injection_primitives_still_strong`).
- **Result:** all three vendor cases moved from MALICIOUS (82-89) to
  SUSPICIOUS (63-69) — not fully cleared to BENIGN (correctly — they're
  unsigned with no recognised installer framework, so there's still no
  positive trust evidence; see "known accepted misses" below), but no
  longer falsely convicted at MALICIOUS severity.

### Finding B (FN) — DPAPI credential access unclassified, then unreachable
- **Why `CryptUnprotectData` matters:** it's the single most universal API
  call across credential-stealer families — RedLine, Lumma, AgentTesla,
  Azorult, and LokiBot are all publicly documented to use it to decrypt
  saved browser passwords/cookies.
- **Missing heuristic:** the API was completely unclassified (SAFE tier) —
  a pure coverage gap.
- **Fix, iteration 1:** added to the ELEVATED tier (conservative — legit
  password managers/VPN clients/browsers also call it for their own
  secrets, so it must never convict alone).
- **Why iteration 1 wasn't enough:** the generic `elevated_api` heuristic
  only fires above 5 co-occurring elevated calls. Real stealer profiles in
  this dataset make 3-5 elevated calls total, so the signal was
  structurally unreachable. `family_06_azorult` still scored 17/BENIGN
  after iteration 1.
- **Fix, iteration 2:** dedicated `credential_theft_pattern` signal (DPAPI
  access **combined with** an outbound network channel) — the specific,
  well-documented stealer-exfiltration shape — tiered above plain DPAPI
  access alone (which stays WEAK, protecting local-only tools like
  password managers).
- **Result:** `family_06_azorult` now scores 46/SUSPICIOUS with
  `CREDENTIAL_THEFT_PATTERN` flagged. Recall improved 89.3% → 93.1% on the
  broader set.

### Finding C (FN, CRITICAL) — signature/publisher trust could launder
confirmed compromise evidence

**This is the most significant finding of this entire Phase 3 engagement.**
See Section 5 below for the full writeup — it's substantial enough to
warrant its own section rather than a bullet here.

## PART 4 — Scoring calibration (evidence-driven, not arbitrary)

Every change in this continuation traces to a specific validation finding,
not a guessed constant:

| Change | Evidence that justified it |
|---|---|
| `_DANGEROUS_INJECTION_SUBSET` split | 3 real driver/hypervisor installer false convictions (NVIDIA, Docker, VirtualBox) |
| `CryptUnprotectData` → ELEVATED tier | Public documentation of 5 named stealer families' TTPs |
| `credential_theft_pattern` dedicated signal | `family_06_azorult` false negative persisting after tier-only fix |
| `signed_trusted`/`signed_valid` compromise guard | A deliberately-constructed supply-chain-compromise probe scoring 34/BENIGN despite a genuine YARA match + injection chain |

No hard-rule threshold, hard-coded score cap, or Bayesian prior/likelihood-
ratio table was touched. No constant was changed without a reproducible
before/after validation number attached to it (all in this report and the
regression tests).

## PART 5 — Confidence calibration (CRITICAL FINDING)

### What was reviewed
`ConfidenceCalculator.calculate()` was already reasonably sophisticated
going into this pass (v9.0 per in-code history): it uses a *ratio* of
strong-to-total signals (not a raw count, avoiding the "more indicators
always = more confidence" pitfall the brief specifically warns about), a
"converging evidence categories" bonus (YARA + dangerous-API + C2 +
behavioral-chain each count once, rewarding diversity of evidence *type*
over sheer volume), and an existing `trust_score`-based penalty when the
score is elevated despite a trusted identity. **This part of the design
was already sound and was NOT changed.**

### What was broken
Reviewing "conflicting evidence" handling (explicitly named in PART 5 of
the brief) led to probing a supply-chain-compromise scenario: a file
**signed by a trusted publisher** that ALSO carries a **confirmed YARA
match** on an APT-implant rule and a **genuine 3-primitive process-
injection chain** (`VirtualAllocEx`+`WriteProcessMemory`+
`CreateRemoteThread`).

**Result before the fix: score 34, classified BENIGN / LOW RISK, 30%
confidence ("low certainty").**

### Root cause
`EvidenceAssembler._identity_signals()` emitted `signed_trusted` (STRONG
negative/benign-leaning) and `signed_valid` (MODERATE negative)
**completely unconditionally** whenever the file was signed by a
recognised publisher — with **no check at all** for independently-
confirmed evidence of compromise. In the Bayesian log-odds combiner, a
STRONG negative signal has almost exactly the same magnitude as a STRONG
positive signal — so "this file is signed" was structurally capable of
*nearly cancelling out* a confirmed YARA match plus a genuine injection
chain.

**This is not a hypothetical edge case.** Stolen and leaked code-signing
certificates, and compromised software-build pipelines, are a
well-documented, real-world attack pattern (the entire category of
"signed malware" and "supply-chain compromise" that security vendors
publish threat-intel reports about every year). A detection engine that
lets a signature substantially override direct evidence of compromise is
not commercial-grade — it is exactly the failure mode sophisticated
attackers specifically target.

**Why this is a confidence-calibration finding, not just a scoring bug:**
the confidence calculator's `trust_penalty` mechanism (which reduces
confidence when score is elevated despite high trust) is the CORRECT
place to express "the evidence conflicts, so be less certain." But because
the underlying **score itself** had already been suppressed to 34 (below
the SUSPICIOUS threshold) by the unconditional signature signal, that
penalty mechanism never even got the chance to matter — there was no
elevated score left to be uncertain about. Fixing the confidence
calculation without fixing the upstream evidence-suppression bug would
have been treating a symptom, not the cause.

### Fix
`signed_trusted`/`signed_valid` now only fire when there is **no**
independently-confirmed compromise evidence: `yara_match_count == 0` AND
no critical-tier (process-injection) API present AND no confirmed C2
contact. This mirrors the exact guard `TrustEvaluator`'s `CERT_TRUSTED`
tier already used (`yara_count == 0`) — the fix makes the scorer's own
Bayesian evidence internally consistent with a design principle the trust
layer already enforced, closing a gap between the two subsystems.

### Result
- Supply-chain-compromise probe: **34/BENIGN, 30% confidence** → **84/
  MALICIOUS, 84% confidence.**
- Zero regression on legitimate signed software: verified across every
  signed clean case in the 64-case dataset (Chrome, Firefox, Adobe, Java,
  Edge, Office, Visual Studio, Intel, system binaries) — none of which
  have any YARA/injection/C2 evidence, so the fix is a complete no-op for
  the ordinary case. See
  `tests/test_accuracy_phase3.py::TestSignatureNeverLaundersConfirmedCompromise::test_legitimate_signed_software_unaffected`.
- Added `family_12_signed_supply_chain_compromise` as a **permanent**
  validation case so this scenario is checked on every future change.

## PART 6 — Detection explainability

Reviewed `_build_explanations()` and `human_summary` output. Overall
quality was already good (clear verdict sentence, ranked reasons, an
explicit "do not execute" action note, and per-signal `[STRENGTH] label`
lines) — **left unchanged except for one addition directly tied to the
Section 5 finding.**

**Gap found:** before the fix, an analyst looking at a MALICIOUS verdict
next to `signed=True, publisher_trusted=True` in the identity summary line
had no way to know whether the signature was even considered, or simply
outweighed. After the fix, the same question arises in the opposite
direction: why *didn't* a signed, publisher-trusted file get the usual
score reduction?

**Addition:** an explicit explanation line, emitted only when a signature/
publisher-trust claim is present but was NOT applied due to confirmed
compromise evidence:

> *"Signature/publisher-trust claim present but NOT applied:
> independently-confirmed compromise evidence (YARA match and/or
> process-injection API and/or active C2) overrides a signature, since a
> valid signature only proves who published the file, not what this
> specific copy currently does (stolen/leaked signing certificates and
> supply-chain compromises are a documented real-world attack pattern)."*

This makes the override explicit and auditable rather than something an
analyst has to infer from raw field values — directly satisfying "why the
final classification was selected" and "which evidence reduced the score"
(or in this case, which evidence that would normally reduce the score,
didn't).

## PART 7 — Statistical validation (real execution)

`validation/results/run12_final_with_confusion_matrix.json`, 64 cases:

```
n_cases                          64
n_clean                          35
n_malicious                      29

Confusion matrix:
                  Predicted Clean   Predicted Malicious/Suspicious
Actual Clean            30                    5
Actual Malicious         2                   27

accuracy                         0.8906
precision                        0.8438
recall                           0.9310
f1_score                         0.8852
false_positive_rate              0.1429
false_negative_rate              0.0690
specificity                      0.8571
detection_rate                   0.9310
classification_distribution      {'BENIGN / LOW RISK': 32, 'SUSPICIOUS': 7, 'MALICIOUS': 25}
average_confidence               0.4778
confidence_stddev                0.3431
```

**Metric methodology (unchanged convention from prior reports):**
SUSPICIOUS is grouped with MALICIOUS for FPR/FNR/precision/recall/
specificity purposes, since a real SOC would route SUSPICIOUS for review
rather than treat it as cleared. This is a conservative choice — all 5
"false positives" in this run are SUSPICIOUS, not MALICIOUS.

**ROC/threshold analysis:** not performed. This engine's classification
boundary is a fixed two-threshold system (SUSPICIOUS≥40, MALICIOUS≥70)
tuned across the multi-phase engineering history documented in this
repository's changelogs, not a single continuous probability sliding
against one dataset. A meaningful ROC curve needs a real, much larger,
independently-labeled corpus to sweep thresholds against without
overfitting to this 64-case set — flagged as future work (PART 8) rather
than fabricated from insufficient data, per the explicit instruction not
to invent statistics.

**Why the top-line numbers look similar to the immediately-prior report
despite real changes:** the FP *severity* dropped substantially (3 cases
moved from MALICIOUS to SUSPICIOUS) even though the FP *count* in this
conservative metric convention didn't change, because those cases still
lack positive trust evidence (unsigned, no installer framework
recognised) and so correctly stay in "flagged for review" territory
rather than being force-cleared to BENIGN. The FN count improved (Azorult
resolved). The single highest-value fix (Section 5) doesn't move this
particular 64-case count at all, because none of the other 63 cases
happen to combine a trusted signature with independently-confirmed
compromise evidence — its value is in closing a *structural* gap that any
future signed-malware sample would otherwise fall through, not in moving
this specific dataset's numbers.

## PART 8 — Enterprise readiness review

**Genuine remaining limitations** (no invented problems):

1. **No real-binary corpus.** Unchanged constraint across every report in
   this series — this environment cannot fetch real installers or malware
   samples. The 64-case structured-fixture dataset is sufficient to find
   and fix concrete engineering defects (this pass found and fixed 4: the
   API-tier split, DPAPI classification, the credential-theft signal, and
   the critical trust-override bug) but is not a statistically powered
   production accuracy estimate.
2. **5 SUSPICIOUS-not-BENIGN "false positives"** remain on unsigned,
   no-installer-framework-recognised software (the SFX edge case,
   PyInstaller, and the 3 driver/hypervisor installers). All are
   correct-by-design given the conservative "absence of evidence is not
   evidence of legitimacy" principle established across this whole
   engagement — but in a production deployment with a large volume of
   unsigned internal/enterprise tooling, this could generate a
   non-trivial SUSPICIOUS review queue. Recommendation: an enterprise
   deployment should pair this engine with an internal software allowlist
   (by hash) for known internal tools, rather than relaxing the engine's
   own evidence requirements.
3. **2 genuine false negatives** (minimal-footprint downloader, single-
   signal LOLBin dropper) — both are single-signal-insufficient-evidence
   cases by design (the engine's core principle: no signal convicts
   alone). This is a real trade-off, not a bug: the alternative (letting
   single signals convict) would reintroduce the over-eager false-positive
   behavior this whole engagement worked to remove.
4. **No dynamic/behavioral analysis tier.** This remains a purely static
   analysis engine. Sophisticated packers/crypters that defeat static
   entropy/import analysis, and malware that only reveals its behavior at
   runtime, are outside what static analysis can resolve. A production
   deployment should treat this engine as one layer in a defense-in-depth
   stack (alongside sandboxing/EDR telemetry), not a sole control.
5. **DarkGate-style AutoIt/UAC-bypass-specific techniques** and general
   **LOLBin command-line abuse beyond PowerShell** (rundll32/mshta/
   regsvr32 with remote script arguments) have no dedicated extraction
   capability — the IOC extractor only captures PowerShell command
   strings currently. Flagged as future work, not fixed here (would
   require new extraction capability, not just new wiring — out of scope
   for a "no unnecessary code churn" pass).

**What is now demonstrably solid** (reviewed, found correct, deliberately
left unchanged):
- `ConfidenceCalculator`'s core diversity/ratio-based design (Section 5).
- `TrustEvaluator`'s tier-gating logic — the `signed_trusted` fix actually
  *validates* that this subsystem's design (require `yara_count==0` for
  full trust) was already correct; the bug was an inconsistency in a
  different subsystem, not a flaw in `TrustEvaluator` itself.
- `human_summary` / `_build_explanations` overall structure (Section 6) —
  one addition made, rest left as-is.
- `known_good_identity` (DEFINITIVE-strength, hash-exact-match) trust
  signal was reviewed against the same "could this launder compromise
  evidence" question as `signed_trusted`. **Deliberately left unchanged**:
  an exact SHA-256 match means the literal same bytes were previously
  vetted (fundamentally stronger ground truth than a publisher/signature
  claim, which only proves who signed the file, not what's inside it), so
  the same attack scenario doesn't apply in the same way. No validation
  evidence surfaced a problem here.

## Final engineering change log (this continuation)

| File | Change | Justification |
|---|---|---|
| `threat_scorer.py` | `CryptUnprotectData` added to ELEVATED API tier | Universal stealer-family TTP, previously unclassified |
| `threat_scorer.py` | `_DANGEROUS_INJECTION_SUBSET` added; `_api_signals` rewritten to escalate only on genuine injection-primitive co-occurrence | 3 real driver/hypervisor installer false convictions |
| `threat_scorer.py` | `credential_theft_pattern`/`credential_store_access` dedicated signals | DPAPI-in-ELEVATED-tier alone was unreachable for realistic stealer API counts |
| `threat_scorer.py` | **`signed_trusted`/`signed_valid` gated on absence of confirmed compromise evidence** | **Critical: prevented signature from laundering a confirmed YARA match + injection chain** |
| `threat_scorer.py` | New explanation line for the trust-override scenario | Explainability gap directly created by the above fix |
| `validation/dataset.py` | +9 named vendor installers, +12 named malware families (incl. the supply-chain-compromise case) | PART 1 requirement; each new case that surfaced a real fix is now a permanent regression guard |
| `validation/run_validation.py` | Added `specificity` and explicit `confusion_matrix` to computed metrics | PART 7 requirement |
| `tests/test_accuracy_phase3.py` | +11 new tests across 3 new test classes (`TestDangerousAPIInjectionVsHousekeepingSplit`, `TestCredentialTheftPatternSignal`, `TestSignatureNeverLaundersConfirmedCompromise`) | Every new heuristic has regression coverage, per PART 9 |
| `tests/test_validation_suite_metrics.py` | Updated `KNOWN_ACCEPTED_MISSES` and metric floors for the 64-case dataset; added explicit supply-chain-compromise conviction check | Baseline must track the real, current dataset |

`trust_manager.py` and `file_analyzer.py`: **no changes in this
continuation** — reviewed, no validation finding implicated either file
this pass (the PyInstaller/installer-framework work in those files is from
the immediately-prior continuation and was left untouched, per
instruction).

## Test results

```
$ python -m pytest tests/ -q
188 passed in ~11-13s
$ python -m pytest tests/ -q -W error::DeprecationWarning
188 passed — zero warnings
```

188 = 178 (start of this continuation) + 10 net new tests.

## Runtime verification (real execution)

```
$ python api_server.py
YARA cache warm: 425 rules loaded, 0 skipped
$ curl http://127.0.0.1:5000/status
{"...", "yara": {"failed_rules": 0, "loaded_rules": 425, ...}, "status": "ok", ...}
$ curl -X POST -F "file=@sample_downloader.ps1" http://127.0.0.1:5000/analyze
HTTP 200 — classification: BENIGN / LOW RISK, score: 5
```

Full pipeline (`FileAnalyzer` → `PEParser` → `HashCalculator` →
`YaraScanner` → `IOCExtractor` → `ThreatScorer` → `TrustManager` →
`OutputFormatter`) confirmed executing end-to-end with no error, producing
a well-formed JSON report, unaffected by this continuation's changes (all
of which are internal to `ThreatScorer`'s evidence assembly).

## Production readiness — updated assessment

Prior assessment (`PHASE3_PRODUCTION_READINESS.md`) stands, reinforced by
this continuation:
- The critical trust-override fix (Section 5) closes what would otherwise
  have been the single most exploitable gap in the entire engine for a
  sophisticated adversary (a stolen certificate would have partially
  defeated detection even in the presence of a confirmed YARA match).
  Finding and fixing this before any production deployment is a
  meaningful improvement to the "can organizations trust this in
  production" question the brief asks about.
- Recommended deployment posture is **unchanged**: SOC/DFIR triage aid now
  (score + explanation + explicit trust-override reasoning as a
  prioritization signal), automated blocking only after a real-corpus
  validation pass. Nothing in this continuation changes that
  recommendation — if anything, the severity of the trust-override bug
  found here reinforces why a human-in-the-loop step remains prudent until
  a much larger, real-world validation pass has been completed.

## Honest closing assessment

Per the instruction to keep iterating until no further high-impact
improvement is apparent: this pass reviewed the DANGEROUS API tier, the
ELEVATED API tier and its reachability thresholds, the confidence
calculator's handling of conflicting evidence, the explainability output,
and the trust/signature interaction — and found and fixed four real
issues of decreasing-then-increasing severity, the last of which (Section
5) is a genuine, structural, high-impact finding rather than a marginal
tuning improvement. Further review of `output_formatter.py`, the API
server's request-handling code, and the YARA rule corpus itself did not
surface additional findings within this pass's scope (accuracy/validation
of the scoring engine) — those subsystems are either unrelated to
detection accuracy (output formatting, HTTP handling) or outside what can
be validated without a real YARA-rule-quality corpus (out of scope: this
phase is about the scoring/trust engine, not YARA rule authorship). No
further changes are recommended without new validation evidence.
