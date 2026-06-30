"""
Raven Malware Engine — Configuration
=======================================
Centralised, environment-variable-driven configuration for production
deployment. Production hardening phase 1.

Why this exists
----------------
Previously, deployment-relevant values (host, port, worker count, upload
size limit, session TTL) were hardcoded directly in api_server.py and
yara_scanner.py. That works for a single developer running the dev server
locally, but is wrong for a product that will be deployed across different
customer environments (on-prem SOC appliance, MSSP multi-tenant host,
cloud container, etc.) — those each need different port bindings, worker
counts tuned to available CPU cores, and upload limits matched to the
largest expected sample size.

All settings here have sane defaults matching the previous hardcoded
behaviour, so existing deployments continue to work unchanged unless the
corresponding environment variable is explicitly set.

Usage
-----
    from config import RavenConfig
    cfg = RavenConfig.from_env()
"""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_str(name: str, default: str) -> str:
    raw = os.environ.get(name)
    return raw if raw is not None and raw.strip() != "" else default


@dataclass(frozen=True)
class RavenConfig:
    """Immutable runtime configuration, populated from environment variables."""

    # ── Network ──────────────────────────────────────────────────────────────
    host: str = "0.0.0.0"
    port: int = 5000

    # ── WSGI server (waitress) ──────────────────────────────────────────────
    # waitress calls these "threads", not "workers" — it is a threaded,
    # single-process WSGI server. This is appropriate here because YARA
    # scanning releases the GIL during rules.match(), so threaded
    # concurrency provides real parallelism for the scan-bound workload.
    wsgi_threads: int = 8
    wsgi_connection_limit: int = 100
    wsgi_channel_timeout: int = 120          # seconds; covers large-file uploads

    # ── Upload handling ──────────────────────────────────────────────────────
    max_content_length_mb: int = 200

    # ── Session storage (SQLite) ─────────────────────────────────────────────
    session_db_path: str = "sessions.db"
    session_ttl_seconds: int = 86400          # 24 hours
    session_cleanup_interval_seconds: int = 3600   # run cleanup at most hourly

    # ── YARA ──────────────────────────────────────────────────────────────────
    yara_scan_timeout_seconds: int = 60

    # ── Logging ───────────────────────────────────────────────────────────────
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "RavenConfig":
        return cls(
            host=_env_str("RAVEN_HOST", cls.host),
            port=_env_int("RAVEN_PORT", cls.port),
            wsgi_threads=_env_int("RAVEN_WSGI_THREADS", cls.wsgi_threads),
            wsgi_connection_limit=_env_int(
                "RAVEN_WSGI_CONNECTION_LIMIT", cls.wsgi_connection_limit
            ),
            wsgi_channel_timeout=_env_int(
                "RAVEN_WSGI_CHANNEL_TIMEOUT", cls.wsgi_channel_timeout
            ),
            max_content_length_mb=_env_int(
                "RAVEN_MAX_UPLOAD_MB", cls.max_content_length_mb
            ),
            session_db_path=_env_str("RAVEN_SESSION_DB", cls.session_db_path),
            session_ttl_seconds=_env_int(
                "RAVEN_SESSION_TTL_SECONDS", cls.session_ttl_seconds
            ),
            session_cleanup_interval_seconds=_env_int(
                "RAVEN_SESSION_CLEANUP_INTERVAL_SECONDS",
                cls.session_cleanup_interval_seconds,
            ),
            yara_scan_timeout_seconds=_env_int(
                "RAVEN_YARA_TIMEOUT_SECONDS", cls.yara_scan_timeout_seconds
            ),
            log_level=_env_str("RAVEN_LOG_LEVEL", cls.log_level),
        )
