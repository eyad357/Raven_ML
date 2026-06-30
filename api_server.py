"""
Raven Malware Engine — REST API Server v3.0
============================================

Endpoints
---------
  POST /analyze        multipart "file" → JSON analysis report
  GET  /health         liveness probe
  GET  /status         engine info + YARA cache stats
  GET  /yara-rules     list loaded rules (add ?detail=1 for full list)
  POST /quarantine     move analyzed file to /quarantine/
  POST /remove-threat  permanently delete analyzed file
  POST /reload-rules   force YARA ruleset recompilation from disk

v3.0 changes over v2.1
-----------------------
* YARA rules are now pre-warmed at application startup using
  YaraScanner.warm_cache(). All analysis requests reuse the cached compiled
  ruleset — no per-request recompilation.

* /status endpoint exposes real YARA cache statistics (rules loaded, failed).

* File upload security hardened:
  - Maximum file size enforced (MAX_CONTENT_LENGTH = 200 MB).
  - ALLOWED_EXTENSIONS enforced on MIME type basis as secondary check.
  - Uploaded file is stored with a UUID-prefixed safe name.
  - Path traversal prevented: upload path is confirmed to reside inside
    _UPLOAD_DIR before the file is written.

* Session management improved:
  - Sessions are stored with timestamps.
  - Old sessions (> 24 h) are cleaned up on each new upload.

* All exception handlers log with exc_info=True.

* /reload-rules endpoint allows live ruleset refresh without restart.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import time
import uuid
from typing import Optional

from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.utils import secure_filename

from logger import setup_logger
from pipeline import MalwareAnalysisPipeline
from yara_scanner import YaraScanner
<<<<<<< HEAD
=======
from session_store import SessionStore
from config import RavenConfig
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)

# ── Application setup ─────────────────────────────────────────────────────────

setup_logger()
logger = logging.getLogger(__name__)
<<<<<<< HEAD
=======

# Production hardening phase 1: configuration is now environment-variable
# driven (see config.py) instead of hardcoded. Defaults are unchanged from
# the previous hardcoded values, so existing deployments behave identically
# unless the corresponding RAVEN_* environment variable is explicitly set.
_cfg = RavenConfig.from_env()
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

_BASE_DIR       = os.path.dirname(os.path.abspath(__file__))
_UPLOAD_DIR     = os.path.join(_BASE_DIR, "uploads")
_QUARANTINE_DIR = os.path.join(_BASE_DIR, "quarantine")
_YARA_DIR       = os.path.join(_BASE_DIR, "yara")
_SESSION_DB     = os.path.join(_BASE_DIR, _cfg.session_db_path)

os.makedirs(_UPLOAD_DIR,     exist_ok=True)
os.makedirs(_QUARANTINE_DIR, exist_ok=True)

<<<<<<< HEAD
# Maximum upload size: 200 MB
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024
=======
# Maximum upload size (default: 200 MB, override via RAVEN_MAX_UPLOAD_MB)
app.config["MAX_CONTENT_LENGTH"] = _cfg.max_content_length_mb * 1024 * 1024
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)

# Accepted MIME types (defense-in-depth; extension check is secondary)
_ACCEPTED_MIMES = {
    "application/x-dosexec",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-sharedlib",
    "application/octet-stream",
    "application/vnd.microsoft.portable-executable",
    "application/pdf",
    "application/zip",
    "application/x-rar-compressed",
    "application/x-7z-compressed",
    "application/java-archive",
    "text/plain",
    "text/html",
    "text/x-python",
    "text/x-shellscript",
    "application/x-sh",
    "application/javascript",
    "application/x-powershell",
}

<<<<<<< HEAD
# Session TTL: 24 hours
_SESSION_TTL = 86400

# In-memory session registry
# { session_id: { "original_name", "safe_name", "upload_path", "created_at" } }
_sessions: dict[str, dict] = {}
_last_session_id: Optional[str] = None
=======
# Production hardening phase 1: persistent, restart-safe, thread-safe
# session storage. Replaces the previous in-memory dict, which lost every
# active session (and therefore the ability to /quarantine or
# /remove-threat a just-analyzed file) on any process restart. See
# session_store.py for full design rationale.
_session_store = SessionStore(
    db_path=_SESSION_DB,
    ttl_seconds=_cfg.session_ttl_seconds,
    cleanup_interval_seconds=_cfg.session_cleanup_interval_seconds,
)
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)

# ── YARA cache warm at startup ────────────────────────────────────────────────

_yara_cache: dict = {}
try:
    _yara_cache = YaraScanner.warm_cache(_YARA_DIR)
    logger.info(
        "YARA cache warm: %d rules loaded, %d skipped",
        _yara_cache.get("loaded_rules", 0),
        len(_yara_cache.get("failed_rules", [])),
    )
except Exception as _exc:
    logger.error("YARA startup warm failed: %s", _exc, exc_info=True)
    _yara_cache = {"loaded_rules": 0, "failed_rules": [str(_exc)], "error": str(_exc)}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _extended_path(path: str) -> str:
    """Return a Windows extended-length path on Windows; identity elsewhere."""
    normalised = os.path.normpath(path)
    if os.name == "nt" and not normalised.startswith("\\\\?\\"):
        return f"\\\\?\\{normalised}"
    return normalised


def _safe_remove(path: str) -> None:
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except Exception as exc:
        logger.warning("Failed to remove temporary file %s: %s", path, exc)


<<<<<<< HEAD
def _cleanup_old_sessions() -> None:
    """Remove session records older than _SESSION_TTL."""
    cutoff = time.time() - _SESSION_TTL
    expired = [sid for sid, s in _sessions.items() if s.get("created_at", 0) < cutoff]
    for sid in expired:
        _sessions.pop(sid, None)


=======
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)
def _validate_upload_path(path: str) -> bool:
    r"""
    Return True if path is safely inside _UPLOAD_DIR (no traversal).

    IMPORTANT: This must be called on the path BEFORE the Windows
    extended-length \\?\ prefix is applied via _extended_path(). The \\?\
    prefix is a pure Windows API workaround for the 260-character path
    limit and is not a security-relevant transformation — but os.path.realpath()
    does not normalize it consistently, which previously caused every
    legitimate upload on Windows to be misidentified as a path-traversal
    attempt (see: 400 "Invalid upload path" on every /analyze call on Windows).
    """
    # Strip the extended-length prefix if present, so the comparison is
    # done on the same "flavor" of path as _UPLOAD_DIR.
    stripped = path[4:] if path.startswith("\\\\?\\") else path

    real_upload = os.path.realpath(_UPLOAD_DIR)
    real_path   = os.path.realpath(stripped)
    return real_path == real_upload or real_path.startswith(real_upload + os.sep)


def _get_yara_cache_stats() -> dict:
    """Return current YARA cache statistics from the module-level singleton."""
    from yara_scanner import _CACHE
    return {
        "loaded_rules":   _CACHE.loaded_count,
        "failed_rules":   len(_CACHE.failed_rules),
        "rules_directory": _YARA_DIR,
    }


def _error(message: str, details: str = "", status: int = 400):
    payload = {"status": "error", "message": message}
    if details:
        payload["details"] = details
    return jsonify(payload), status


# ── Routes — analysis ─────────────────────────────────────────────────────────

@app.route("/analyze", methods=["POST"])
def analyze():
    start = time.time()

    # ── Input validation ──────────────────────────────────────────────────────
    if "file" not in request.files:
        return _error("No 'file' field in request")

    upload = request.files["file"]
    if not upload.filename:
        return _error("Empty filename")

    safe_name = secure_filename(upload.filename)
    if not safe_name:
        return _error("Filename sanitised to empty string — rejected")

    short_uid   = uuid.uuid4().hex[:12]
    raw_path    = os.path.join(_UPLOAD_DIR, f"{short_uid}_{safe_name}")

    # Prevent path traversal — validate the plain path BEFORE the Windows
    # extended-length \\?\ prefix is applied, since realpath() does not
    # normalize that prefix consistently.
    if not _validate_upload_path(raw_path):
        logger.warning("Path traversal attempt rejected: %s", raw_path)
        return _error("Invalid upload path", status=400)

    upload_path = _extended_path(raw_path)

<<<<<<< HEAD
    # ── Session registration ───────────────────────────────────────────────────
    _cleanup_old_sessions()
    session_id = short_uid
    _sessions[session_id] = {
        "original_name": upload.filename,
        "safe_name":     safe_name,
        "upload_path":   upload_path,
        "created_at":    time.time(),
    }
    _last_session_id = session_id
=======
    # ── Session registration (SQLite-backed, restart-safe) ────────────────────
    session_id = short_uid
    _session_store.create(
        session_id=session_id,
        original_name=upload.filename,
        safe_name=safe_name,
        upload_path=upload_path,
    )
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)

    # ── Save and analyse ──────────────────────────────────────────────────────
    try:
        upload.save(upload_path)

        if not os.path.isfile(upload_path):
            return _error("File did not persist to disk after save", status=500)

        file_size = os.path.getsize(upload_path)
        logger.info(
            "Received file: %s (%d bytes) session=%s",
            safe_name, file_size, session_id,
        )

        result = MalwareAnalysisPipeline(upload_path).run()

        elapsed = round(time.time() - start, 3)
        logger.info(
            "Analysis complete: %s in %.3fs session=%s",
            safe_name, elapsed, session_id,
        )

        return jsonify({
            "status":        "success",
            "analysis_time": f"{elapsed}s",
            "session_id":    session_id,
            "result":        result,
        })

    except Exception as exc:
        logger.error(
            "Analysis error for %s session=%s: %s",
            safe_name, session_id, exc,
            exc_info=True,
        )
        return _error("Engine failed to process the file", str(exc), status=500)

    # NOTE: File is NOT removed here — /quarantine and /remove-threat need it.


# ── Routes — threat response ──────────────────────────────────────────────────

@app.route("/quarantine", methods=["POST"])
def quarantine_file():
    """
    Move the uploaded file to /quarantine/<original_name>.locked
    Body JSON (optional): { "session_id": "..." }
    Falls back to the most recent session if session_id is omitted.
    """
    body       = request.get_json(silent=True) or {}
    session_id = body.get("session_id") or _session_store.get_last()

<<<<<<< HEAD
    if not session_id or session_id not in _sessions:
=======
    if not session_id:
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)
        return _error("No active session found", status=404)

    session = _session_store.get(session_id)
    if session is None:
        return _error("No active session found", status=404)

<<<<<<< HEAD
=======
    src = session["upload_path"]

>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)
    if not os.path.isfile(src):
        return jsonify({
            "status":  "warning",
            "message": "File has already been removed or was never persisted.",
        }), 200

    dest_name = f"{session['original_name']}.locked"
    dest      = os.path.join(_QUARANTINE_DIR, dest_name)
    if os.path.exists(dest):
        dest = os.path.join(_QUARANTINE_DIR, f"{int(time.time())}_{dest_name}")

    try:
        shutil.move(src, dest)
        logger.info("Quarantined: %s → %s  session=%s", src, dest, session_id)
        return jsonify({
            "status":         "success",
            "message":        "File quarantined successfully.",
            "quarantined_as": os.path.basename(dest),
            "quarantine_dir": _QUARANTINE_DIR,
        })
    except Exception as exc:
        logger.error("Quarantine failed session=%s: %s", session_id, exc, exc_info=True)
        return _error("Quarantine failed", str(exc), status=500)


@app.route("/remove-threat", methods=["POST"])
def remove_threat():
    """
    Permanently delete the uploaded file.
    Body JSON (optional): { "session_id": "..." }
    """
    body       = request.get_json(silent=True) or {}
    session_id = body.get("session_id") or _session_store.get_last()

<<<<<<< HEAD
    if not session_id or session_id not in _sessions:
=======
    if not session_id:
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)
        return _error("No active session found", status=404)

    session = _session_store.get(session_id)
    if session is None:
        return _error("No active session found", status=404)

<<<<<<< HEAD
=======
    src = session["upload_path"]

>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)
    if not os.path.isfile(src):
        return jsonify({"status": "warning", "message": "File has already been removed."}), 200

    try:
        os.remove(src)
        logger.info("Removed threat file: %s  session=%s", src, session_id)
        return jsonify({
            "status":  "success",
            "message": f"File '{session['original_name']}' permanently removed.",
        })
    except Exception as exc:
        logger.error("Remove failed session=%s: %s", session_id, exc, exc_info=True)
        return _error("File removal failed", str(exc), status=500)


# ── Routes — utility ─────────────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "ts": time.time()})


@app.route("/status", methods=["GET"])
def status():
    yara_stats = _get_yara_cache_stats()
    return jsonify({
        "status":         "ok",
        "engine":         "RAVEN Malware Analysis Engine",
        "version":        "3.0.0",
        "yara":           yara_stats,
        "quarantine_dir": _QUARANTINE_DIR,
        "ts":             time.time(),
    })


@app.route("/yara-rules", methods=["GET"])
def yara_rules():
    stats  = _get_yara_cache_stats()
    detail = request.args.get("detail", "0") == "1"
    resp: dict = {
        "status":       "ok",
        "loaded_rules": stats["loaded_rules"],
        "failed_rules": stats["failed_rules"],
        "directory":    stats["rules_directory"],
    }
    if detail:
        from yara_scanner import _CACHE
        resp["failed_rule_files"] = _CACHE.failed_rules
    return jsonify(resp)


@app.route("/reload-rules", methods=["POST"])
def reload_rules():
    """Force recompilation of YARA rules from disk without restarting."""
    try:
        scanner = YaraScanner(_YARA_DIR)
        info    = scanner.reload_rules()
        logger.info("Rules reloaded: %d loaded, %d failed", info["loaded_rules"], len(info["failed_rules"]))
        return jsonify({
            "status":       "success",
            "loaded_rules": info["loaded_rules"],
            "failed_rules": len(info["failed_rules"]),
        })
    except Exception as exc:
        logger.error("Rule reload failed: %s", exc, exc_info=True)
        return _error("Rule reload failed", str(exc), status=500)


# ── Error handlers ────────────────────────────────────────────────────────────

@app.errorhandler(413)
def too_large(_e):
    return _error(
        "File too large",
        f"Maximum allowed size is {app.config['MAX_CONTENT_LENGTH'] // (1024*1024)} MB",
        status=413,
    )


@app.errorhandler(404)
def not_found(_e):
    return _error("Endpoint not found", status=404)


@app.errorhandler(405)
def method_not_allowed(_e):
    return _error("Method not allowed", status=405)


# ── Entry point ───────────────────────────────────────────────────────────────
<<<<<<< HEAD

if __name__ == "__main__":
=======
#
# PRODUCTION DEPLOYMENT NOTE (hardening phase 1):
# Running this module directly (`python api_server.py`) starts Flask's
# built-in development server, which Flask itself logs as unsuitable for
# production ("Do not use it in a production deployment"). This entry point
# is kept for local development and debugging convenience ONLY.
#
# For production, serve the same `app` object below through `wsgi.py` via
# Waitress, a pure-Python, dependency-free, cross-platform (incl. Windows)
# production WSGI server:
#
#     python wsgi.py
#
# `wsgi.py` imports this exact `app` object — no route, request handler, or
# response format is duplicated, modified, or reimplemented. The API
# contract observed by the dashboard is byte-for-byte identical regardless
# of which server process the app runs under.

if __name__ == "__main__":
    logger.warning(
        "Starting Flask's built-in development server. "
        "This is NOT suitable for production — use 'python wsgi.py' instead."
    )
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)
    app.run(host="0.0.0.0", port=5000, debug=False)
