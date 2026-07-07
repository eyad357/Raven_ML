# Engineering Changelog — Phase 1 Production Hardening

This document records the engineering rationale behind every architectural
decision made during Phase 1. It is intended for senior engineers who need to
understand *why* choices were made, not just what changed.

---

## 1. Git Merge Conflict Resolution

**Problem:** The repository had unresolved `<<<<<<< HEAD` / `=======` /
`>>>>>>>` markers committed into `api_server.py`, `pipeline.py`,
`requirements.txt`, and the test files. Python parsed some blocks as dead
string literals rather than raising a SyntaxError, so the module loaded but
referenced names (`_sessions`, `_cleanup_old_sessions`) that were removed
in the "production hardening phase 1" branch being merged. This produced
`AttributeError` at runtime the moment those paths executed.

**Decision:** Keep the `d4fe711` (production hardening) side in every conflict.
The HEAD side represented an older in-memory / Flask-dev implementation that
the hardening branch had intentionally superseded.

**Why not a quick fix:** Selectively patching individual `AttributeError`s
without resolving the underlying conflict would have left the codebase in
an inconsistent state — some code paths using the new `SessionStore`, others
still referencing `_sessions`. Resolving the conflict is the only correct fix.

---

## 2. Waitress WSGI Server

**Problem:** The application started with Flask's built-in server
(`app.run(debug=False)`). Flask explicitly documents this as unsuitable for
production: it is single-threaded, does not handle concurrent requests safely,
and exposes the Werkzeug debugger in misconfigured environments.

**Decision:** Waitress via a dedicated `wsgi.py` entry point. Configuration:
- 8 threads: enough for typical SOC-team concurrent usage without over-allocation.
- `connection_limit=100`: prevents connection-exhaustion under load.
- `channel_timeout=120s`: appropriate for large-file analysis that may take
  30–60 seconds.

**Why Waitress over gunicorn:** gunicorn requires `os.fork()` and does not
run on Windows. Waitress is pure Python, cross-platform, and ships with zero
native build dependencies — critical for a product targeting Windows endpoints.

---

## 3. SQLite Session Storage

**Problem:** Sessions were stored in a module-level dict (`_sessions`).
This meant every server restart lost all in-progress sessions, the server
was not forkable without session-loss, and there was no TTL enforcement.

**Decision:** `SessionStore` backed by SQLite (stdlib `sqlite3`). Key choices:
- **WAL mode** (`PRAGMA journal_mode=WAL`): allows concurrent readers while
  a writer is active, critical for multi-threaded Waitress.
- **Foreign-key enforcement** off by default in sqlite3 — not needed here since
  the store is a single flat table.
- **Background cleanup thread** with configurable interval rather than cleanup
  on-request — avoids adding latency to analysis requests.
- **No ORM**: The session store has three operations (create, get, list). An ORM
  would add a dependency and indirection with zero benefit at this scale.

---

## 4. logger.py — Level Override Fix

**Problem:** `logging.basicConfig()` is explicitly documented as a no-op
when any handler is already attached to the root logger. In practice this
means that if pytest, gunicorn, or any upstream caller had configured logging
before `setup_logger()` ran, the call silently had no effect — including
the level argument. Calling `setup_logger(logging.DEBUG)` after an INFO setup
had no observable effect.

**Decision:** Explicit `StreamHandler` + `Formatter` installation. The handler
is installed only once (tracked by `_handler_installed`), but `setLevel()` is
called on both the root logger and all existing handlers on every call, so
subsequent calls with a different level always take effect.

---

## 5. file_analyzer.py — Magic Bytes Cache

**Problem:** `analyze()` called `_get_magic()` three times in a single
invocation: once for the raw `magic` field in the return dict, once inside
`_get_file_type()`, and once inside `_is_pe()`. Each call opened the file,
read 8 bytes, and closed it — three file-system operations to read the same
8 bytes.

**Decision:** Instance-level cache using a sentinel object (`_MAGIC_UNSET`)
to distinguish "not yet read" from "read and returned None (I/O error)".
A boolean flag like `_magic_loaded` could not distinguish between "not yet
read" and "successfully read but the file returned None".

**Why not a `@functools.cached_property`:** `cached_property` requires the
instance to have a `__dict__` (i.e. not use `__slots__`), and it does not
allow distinguishing None-from-error from not-yet-computed. The sentinel
pattern is explicit and readable.

---

## 6. pe_parser.py — Import Placement

**Problem:** `import datetime` was nested inside `_get_timestamp()`. Python
caches module imports in `sys.modules`, so performance is not meaningfully
affected after the first call. However, nested imports:
1. Hide the module's dependencies from static analysis tools (mypy, ruff,
   grep-based dependency scanners).
2. Add a `sys.modules` dict lookup on every call (minor but unnecessary).
3. Violate PEP 8 and the project's own coding conventions.

**Decision:** Move to module top level. Zero runtime risk, improves
maintainability and static analysis coverage.

---

## 7. threat_scorer.py — BayesianCombiner._CATEGORY_MAP

**Problem:** `_category()` rebuilt a 23-entry dict literal on every invocation.
It is called once per evidence signal per analysis run. With a typical scan
producing 15–25 signals, this is 15–25 redundant dict allocations and the
corresponding GC pressure per analysis.

**Decision:** Promote to a class-level constant (`_CATEGORY_MAP`). The dict is
allocated once at class definition time and shared across all calls.

**Why this and not memoization (`@lru_cache`):** `@lru_cache` on a classmethod
works but the cache key would be the string key itself, making it equivalent
to a dict lookup plus cache overhead. A class-level dict is simpler, faster,
and has no memory growth risk.

---

## 8. pytest Deprecation Warning Fix

**Problem:** `TestAPI.client` was decorated with `@pytest.fixture(scope="class")`
but defined as a regular instance method. pytest 8.x deprecated this pattern
because instance attributes set in a class-scoped fixture are not visible to
test methods (each test gets a new instance, the fixture runs once per class).
The warning reads `PytestRemovedIn10Warning` — it will become an error in
pytest 10.

**Decision:** Add `@classmethod` and rename `self` to `cls`. This is the
migration path documented in the pytest deprecation notice. The fixture
continues to work identically; the warning is eliminated.

---

## 9. Cross-Platform Test Portability

**Problem:** Three memory-efficiency regression tests used `import resource` /
`resource.getrusage(resource.RUSAGE_SELF).ru_maxrss`. The `resource` module
is part of the POSIX C standard library and does not exist on Windows.
Additionally, `ru_maxrss` units differ between Linux (kilobytes) and macOS
(bytes), meaning the `/1024` conversion in the existing tests would have been
incorrect on macOS even on POSIX.

**Decision:**
- `test_file_analyzer.py` / `test_hash_calculator.py`: replace with `psutil`
  via `pytest.importorskip` (test is automatically skipped if psutil is absent
  rather than failing with `ModuleNotFoundError`).
- `test_string_extractor.py`: the `import resource` was dead code (never
  used). Removed; added a proper optional RSS check via `try/except ImportError`
  so the timing and correctness assertions always run on all platforms.
- `psutil` added to `requirements.txt` under Testing.

---

## Modules Reviewed and Left Unchanged

| Module | Assessment |
|---|---|
| `data_cleaning.py` | Clean. Single responsibility, correct, no dead code, appropriate typing. No changes justified. |
| `ioc_extractor.py` | Clean. Well-structured regex pipeline, uses mmap correctly, no hidden failure paths. |
| `output_formatter.py` | Clean. Defensive dict access, no dead code, correctly handles all missing-field cases. |
| `hash_calculator.py` | Clean. Correctly streams large files in chunks, all handles closed properly. |
| `yara_scanner.py` | Clean. Thread-safe cache, correct warm_cache API, proper initialization state tracking. |
| `trust_manager.py` | Clean after phase 1 logging fix. Complex but justified by the scoring logic it implements. |

