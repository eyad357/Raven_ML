"""
RAVEN Malware Engine — REST API Server  v2.1
============================================

Endpoints
---------
  POST /analyze           multipart  "file"  → JSON analysis report
  GET  /health            liveness probe
  GET  /status            engine info + YARA stats
  GET  /yara-rules        list loaded rules
  POST /quarantine        move last-analyzed file to /quarantine/
  POST /remove-threat     permanently delete last-analyzed file
"""

import json
import logging
import os
import queue
import shutil
import threading
import time
import uuid
from typing import Generator

from flask import Flask, Response, jsonify, request, stream_with_context
from flask_cors import CORS
from werkzeug.utils import secure_filename

from pipeline import MalwareAnalysisPipeline

# ─────────────────────────────────────────────────────────────────
# APP SETUP
# ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)

_BASE_DIR       = os.path.dirname(os.path.abspath(__file__))
_UPLOAD_DIR     = os.path.join(_BASE_DIR, "uploads")
_QUARANTINE_DIR = os.path.join(_BASE_DIR, "quarantine")
_YARA_DIR       = os.path.join(_BASE_DIR, "yara")

os.makedirs(_UPLOAD_DIR,     exist_ok=True)
os.makedirs(_QUARANTINE_DIR, exist_ok=True)

# In-memory registry of the most recent analysis session
# { session_id: { "original_name": ..., "upload_path": ..., "safe_name": ... } }
_sessions: dict[str, dict] = {}
_last_session_id: str | None = None


# ─────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────

def _extended_path(path: str) -> str:
    normalised = os.path.normpath(path)
    if os.name == "nt" and not normalised.startswith("\\\\?\\"):
        return f"\\\\?\\{normalised}"
    return normalised


def _safe_remove(path: str) -> None:
    try:
        time.sleep(0.1)
        os.remove(path)
    except Exception as exc:
        logger.warning("Temporary file cleanup deferred — %s", exc)


def _get_yara_stats() -> dict:
    if not os.path.isdir(_YARA_DIR):
        return {"directory": _YARA_DIR, "exists": False, "rule_files": 0}
    yar_files = [
        f for f in os.listdir(_YARA_DIR)
        if f.endswith((".yar", ".yara", ".rule"))
    ]
    return {
        "directory":  _YARA_DIR,
        "exists":     True,
        "rule_files": len(yar_files),
        "files":      yar_files[:50],
    }


def _sse_event(data: dict, event: str = "message") -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


# ─────────────────────────────────────────────────────────────────
# ROUTES — analysis
# ─────────────────────────────────────────────────────────────────

@app.route("/analyze", methods=["POST"])
def analyze():
    global _last_session_id
    start = time.time()

    if "file" not in request.files:
        return jsonify({"status": "error", "message": "No file field in request"}), 400

    upload = request.files["file"]
    if not upload.filename:
        return jsonify({"status": "error", "message": "Empty filename"}), 400

    safe_name   = secure_filename(upload.filename)
    short_uid   = uuid.uuid4().hex[:8]
    raw_path    = os.path.join(_UPLOAD_DIR, f"{short_uid}_{safe_name}")
    upload_path = _extended_path(raw_path)

    # Register session BEFORE analysis so /quarantine can use it even on failure
    session_id = short_uid
    _sessions[session_id] = {
        "original_name": upload.filename,
        "safe_name":     safe_name,
        "upload_path":   upload_path,
    }
    _last_session_id = session_id

    try:
        upload.save(upload_path)

        if not os.path.exists(upload_path):
            raise IOError("File did not persist to disk after save.")

        logger.info("Received file: %s (%d bytes)", safe_name, os.path.getsize(upload_path))

        result = MalwareAnalysisPipeline(upload_path).run()

        return jsonify({
            "status":        "success",
            "analysis_time": f"{round(time.time() - start, 2)}s",
            "session_id":    session_id,
            "result":        result,
        })

    except Exception as exc:
        logger.error("Analysis error: %s", exc, exc_info=True)
        return jsonify({
            "status":  "error",
            "message": "Engine failed to process the file.",
            "details": str(exc),
        }), 500

    # NOTE: Do NOT remove the file in `finally` — quarantine/remove need it.
    # The file is cleaned up by /quarantine or /remove-threat, or on next upload.


# ─────────────────────────────────────────────────────────────────
# ROUTES — threat response
# ─────────────────────────────────────────────────────────────────

@app.route("/quarantine", methods=["POST"])
def quarantine_file():
    """
    Move the uploaded file to /quarantine/<original_name>.locked
    Body (JSON): { "session_id": "..." }   (optional — falls back to last session)
    """
    body       = request.get_json(silent=True) or {}
    session_id = body.get("session_id") or _last_session_id

    if not session_id or session_id not in _sessions:
        return jsonify({"status": "error", "message": "No active session found"}), 404

    session = _sessions[session_id]
    src     = session["upload_path"]

    if not os.path.exists(src):
        return jsonify({
            "status":  "warning",
            "message": "File has already been removed or was never persisted.",
        }), 200

    dest_name = f"{session['original_name']}.locked"
    dest      = os.path.join(_QUARANTINE_DIR, dest_name)

    # Avoid collisions
    if os.path.exists(dest):
        ts    = int(time.time())
        dest  = os.path.join(_QUARANTINE_DIR, f"{ts}_{dest_name}")

    try:
        shutil.move(src, dest)
        logger.info("Quarantined: %s → %s", src, dest)
        return jsonify({
            "status":       "success",
            "message":      f"File quarantined successfully.",
            "quarantined_as": os.path.basename(dest),
            "quarantine_dir": _QUARANTINE_DIR,
        })
    except Exception as exc:
        logger.error("Quarantine failed: %s", exc)
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/remove-threat", methods=["POST"])
def remove_threat():
    """
    Permanently delete the uploaded file.
    Body (JSON): { "session_id": "..." }   (optional — falls back to last session)
    """
    body       = request.get_json(silent=True) or {}
    session_id = body.get("session_id") or _last_session_id

    if not session_id or session_id not in _sessions:
        return jsonify({"status": "error", "message": "No active session found"}), 404

    session = _sessions[session_id]
    src     = session["upload_path"]

    if not os.path.exists(src):
        return jsonify({
            "status":  "warning",
            "message": "File has already been removed.",
        }), 200

    try:
        os.remove(src)
        logger.info("Removed threat file: %s", src)
        return jsonify({
            "status":  "success",
            "message": f"File '{session['original_name']}' permanently removed.",
        })
    except Exception as exc:
        logger.error("Remove failed: %s", exc)
        return jsonify({"status": "error", "message": str(exc)}), 500


# ─────────────────────────────────────────────────────────────────
# ROUTES — utility
# ─────────────────────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "ts": time.time()})


@app.route("/status", methods=["GET"])
def status():
    yara_stats = _get_yara_stats()
    return jsonify({
        "status":  "ok",
        "engine":  "RAVEN Malware Analysis Engine",
        "version": "2.1.0",
        "yara":    yara_stats,
        "quarantine_dir": _QUARANTINE_DIR,
        "ts":      time.time(),
    })


@app.route("/yara-rules", methods=["GET"])
def yara_rules():
    detail = request.args.get("detail", "0") == "1"
    stats  = _get_yara_stats()
    if not stats["exists"]:
        return jsonify({
            "status":  "warning",
            "message": "YARA rules directory not found",
            "yara":    stats,
        }), 404
    resp = {
        "status":     "ok",
        "rule_files": stats["rule_files"],
        "directory":  stats["directory"],
    }
    if detail:
        resp["files"] = stats.get("files", [])
    return jsonify(resp)


# ─────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(debug=True, port=5000, threaded=True)