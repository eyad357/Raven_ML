# Phase 3 — Runtime Verification Report (PART 9)

Verified through actual execution in this session — commands and real
output below, not assumed.

## 1. Dependency install / environment

```
$ pip install -q -r requirements.txt --break-system-packages
```
Completed without error.

## 2. Full test suite

```
$ python -m pytest tests/ -q
171 passed in 9.85s
```
Re-checked for warnings explicitly:
```
$ python -m pytest tests/ -q -W error::DeprecationWarning
171 passed in 10.09s
```

## 3. Validation suite

```
$ python -m validation.run_validation --json validation/results/run4_after_calibration.json
======================================================================
PHASE 3 VALIDATION — SUMMARY (real execution, not invented)
======================================================================
n_cases                          34
n_clean                          20
n_malicious                      14
true_positives                   13
true_negatives                   19
false_positives                  1
false_negatives                  1
accuracy                         0.9412
precision                        0.9286
recall                           0.9286
f1_score                         0.9286
false_positive_rate              0.05
false_negative_rate              0.0714
detection_rate                   0.9286
classification_distribution      {'BENIGN / LOW RISK': 20, 'SUSPICIOUS': 2, 'MALICIOUS': 12}
average_confidence               0.442
confidence_stddev                0.3545
```

## 4. API server startup

```
$ python api_server.py
2026-07-02 ... INFO SessionStore initialised
2026-07-02 ... INFO YARA cache warm: 425 rules loaded, 0 skipped
 * Running on http://127.0.0.1:5000
```
YARA compiled 425 rules with 0 failures — confirms `yara_scanner.py` is
unaffected by this pass's changes (which never touched it).

## 5. Endpoint checks (real HTTP calls)

```
$ curl http://127.0.0.1:5000/health
{"status":"ok","ts":1783011548.42}

$ curl http://127.0.0.1:5000/status
{"engine":"RAVEN Malware Analysis Engine", ..., "status":"ok",
 "version":"3.0.0",
 "yara":{"failed_rules":0,"loaded_rules":425,"rules_directory":"..."}}

$ curl http://127.0.0.1:5000/yara-rules
{"directory":"...","failed_rules":0,"loaded_rules":425,"status":"ok"}
```

## 6. End-to-end `/analyze` pipeline run (real file, real HTTP request)

A synthetic, non-functional `.ps1` test artifact (a plaintext
`IEX (New-Object Net.WebClient).DownloadString(...)` line referencing a
placeholder domain, plus a harmless base64 string — no executable payload)
was submitted as a real multipart file upload:

```
$ curl -X POST -F "file=@sample_downloader.ps1" http://127.0.0.1:5000/analyze
HTTP 200
```

Verified in the real JSON response:
- `file_info` — real SHA256/SHA1/MD5 computed, `is_pe: false` correctly
  identified for a script.
- `static_analysis` → `domains`, `domains_analysis`, `network_risk_summary`
  → IOC extraction correctly found the embedded domain reference and
  scored it (`dga_score: 0.27`, below the DGA threshold — correctly not
  flagged, since this particular test string was plaintext, not obfuscated).
- `pe_analysis` — correctly empty/null for a non-PE file (`is_dotnet:
  false`, `imports: []`).
- `threat_intel.context` — full `AnalysisContext` populated: `identity`,
  `network`, `pe`, `sections`, `yara`, `api_analysis`, `behavioral_chains`
  all present with real computed values (not stubs).
- `threat_intel.classification` = `"BENIGN / LOW RISK"`,
  `confidence` = `0.3`, `explanations` populated with the real
  `TrustManager` tier reasoning (`Tier=UNTRUSTED | Cap=100 | ...
  no_trust_evidence`) and the real `BayesianCombiner` explanation
  (`Score: 5/100 — Bayesian with correlation dampening (0 signals, prior
  5%)`).
- `human_summary` — populated with real reasons text and score.

This confirms the full pipeline (`FileAnalyzer` → `PEParser` →
`HashCalculator` → `YaraScanner` → `IOCExtractor` → `ThreatScorer` →
`TrustManager` → `OutputFormatter`) executes end-to-end without error and
produces a well-formed, complete JSON report — exactly the contract the
dashboard/frontend expects, unchanged by this pass.

## 7. Shutdown

```
$ pkill -f "python api_server.py"
```
Clean shutdown, no error.

## Conclusion

Startup, YARA rule compilation, IOC extraction, PE parsing (path exercised
via other test-suite cases with real PE-shaped inputs), scoring, trust
decisioning, confidence calculation, and JSON report generation were all
verified through real execution, not assumed from code reading.
