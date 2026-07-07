# Raven Malware Analysis Engine — Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Phase 1 Final] — 2026-07-01

### Fixed
- Resolved all unresolved Git merge conflict markers across `api_server.py`,
  `pipeline.py`, `requirements.txt`, `tests/test_pipeline.py`, and
  `tests/test_yara_scanner.py` (conflict between HEAD and d4fe711).
- `platform` test portability: replaced Unix-only `resource.getrusage()` with
  cross-platform `psutil.Process().memory_info().rss` in three test files.
  Tests now pass on Windows, macOS, and Linux without modification.

### Changed (Phase 1 — Engineering hardening)

#### YARA Rules
- `RAT_PoetRATPython.yar`: removed trailing `|` in `grammer_massacre` regex
  that caused catastrophic backtracking / timeout on large files.
- `MALW_AZORULT.yar`: removed `import "cuckoo"` dependency (not available in
  standard yara-python); detection logic preserved using static analysis only.

#### Deployment
- `wsgi.py`: replaced Flask dev server with Waitress (production WSGI,
  multi-threaded, no fork required, full Windows support).
  Configuration: 8 threads, connection_limit=100, channel_timeout=120s.

#### Session storage
- `session_store.py` (new): SQLite-backed persistent session store replacing
  the in-memory `_sessions` dict. Thread-safe, restart-safe, auto-cleanup
  of sessions older than TTL (default 24h). Runs cleanup on a background
  thread (interval configurable via `RAVEN_SESSION_CLEANUP_INTERVAL`).

#### Logging
- `logger.py` v2.0: replaced `logging.basicConfig()` (no-op if handlers
  already attached) with an explicit `StreamHandler` + `Formatter` setup.
  Level overrides now take effect even after initial configuration.

#### `file_analyzer.py` v8.2
- Magic bytes cached on first read via `_magic_cache` sentinel pattern.
  `analyze()` previously called `_get_magic()` three times (once for the
  raw field, once inside `_get_file_type()`, once inside `_is_pe()`),
  opening the file three times for 8 bytes each read. Now one open per
  instance.

#### `pe_parser.py` v3.1
- `import datetime` moved from inside `_get_timestamp()` to module top level.
- All `except Exception` handlers that previously swallowed errors silently
  now log at `DEBUG` level with file path and original exception.

#### `string_extractor.py`
- `import os` moved from inside `_extract_impl()` to module top level.

#### `trust_manager.py`
- `_self_test()` `print()` calls replaced with `logging.getLogger()` calls.
  Self-test output can now be suppressed, redirected, or captured by pytest.

#### `pipeline.py`
- `__main__` block `print()` calls replaced with `logger` and `sys.stdout`.
  JSON output now goes to stdout; log messages go to stderr (no interleaving).
- `sys` moved to module-level import.

#### `threat_scorer.py` v9.1
- `BayesianCombiner._CATEGORY_MAP` promoted from a local variable rebuilt
  on every `_category()` call to a class-level constant allocated once at
  import time. Eliminates 15–25 redundant dict allocations per analysis run.

### Added
- `psutil>=5.9.0` added to `requirements.txt` under Testing section.
  Enables cross-platform memory-efficiency regression tests.
- `CHANGELOG.md` (this file).
- `ENGINEERING_CHANGELOG_PHASE1.md` — detailed technical rationale for every
  architectural decision made during Phase 1.
- `PRODUCTION_READINESS_ASSESSMENT.md` — formal assessment of engine readiness
  for commercial deployment.

### Tests
- `tests/test_file_analyzer.py`: `test_large_pe_memory_bounded` now uses
  `psutil` via `pytest.importorskip` instead of `resource`.
- `tests/test_hash_calculator.py`: `test_large_file_bounded_memory` now uses
  `psutil` via `pytest.importorskip` instead of `resource`.
- `tests/test_string_extractor.py`: dead `import resource` removed; optional
  RSS assertion added via `try/except ImportError` so timing and correctness
  assertions always run regardless of psutil availability.
- `tests/test_pipeline.py`: `TestAPI.client` fixture converted to
  `@classmethod` to silence `PytestRemovedIn10Warning` about class-scoped
  instance method fixtures.

### Test results (final)
```
149 passed, 0 warnings in 11.20s
```

---

## [Phase 0 — Initial stabilisation] — 2026-06-30

### Fixed
- Resolved runtime `AttributeError: 'YaraScanner' has no attribute 'warm_cache'`
  caused by unresolved merge conflict markers in `api_server.py`.
- YARA rules now load correctly on startup (425 rules, 0 failures).
- Pipeline no longer continues after YARA initialisation failure.
- Threat scoring engine no longer produces MALICIOUS verdict when core
  detection engines failed to execute (confidence-weighting applied).
- False positive on `dxwebsetup.exe` (legitimate Microsoft installer)
  classified as Threat Score 95 — corrected by confidence/evidence reweighting.
