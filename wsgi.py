"""
Raven Malware Engine — Production WSGI Entry Point
======================================================
Production hardening phase 1.

Serves the existing `app` object from api_server.py through Waitress, a
pure-Python, production-grade WSGI server with no native build dependencies
and full Windows support (unlike gunicorn, which requires fork() and does
not run on Windows at all — relevant here since the engine has been
operated on a Windows host).

This module does NOT define any new routes, modify any existing route, or
alter any request/response handling. It imports the exact same Flask `app`
object that api_server.py's dev-server entry point uses. The dashboard's
API contract is identical regardless of which WSGI server fronts it.

Usage
-----
    python wsgi.py

Configuration is environment-variable driven (see config.py):
    RAVEN_HOST                  default: 0.0.0.0
    RAVEN_PORT                  default: 5000
    RAVEN_WSGI_THREADS          default: 8
    RAVEN_WSGI_CONNECTION_LIMIT default: 100
    RAVEN_WSGI_CHANNEL_TIMEOUT  default: 120 (seconds)

Why threads, not worker processes
-----------------------------------
Waitress is a single-process, multi-threaded WSGI server. YARA's
`rules.match()` releases the GIL during the actual scan (it's a C
extension), so threaded concurrency in Waitress gives genuine parallelism
for the scan-bound workload here without the deployment complexity of a
process-per-worker model (no shared-memory rules cache duplication, no
need for a process manager). For a CPU-bound, single-host deployment this
is the simpler and equally effective choice; if horizontal scaling across
multiple machines is needed later, front several Waitress instances with a
reverse proxy / load balancer rather than switching server models.
"""

from __future__ import annotations

import logging

from waitress import serve

from api_server import app          # the exact, unmodified Flask app object
from config import RavenConfig
from logger import setup_logger

logger = logging.getLogger(__name__)


def main() -> None:
    cfg = RavenConfig.from_env()
    setup_logger(level=getattr(logging, cfg.log_level.upper(), logging.INFO))

    logger.info(
        "Starting Raven API via Waitress (production WSGI) — "
        "host=%s port=%d threads=%d connection_limit=%d channel_timeout=%ds",
        cfg.host, cfg.port, cfg.wsgi_threads,
        cfg.wsgi_connection_limit, cfg.wsgi_channel_timeout,
    )

    serve(
        app,
        host=cfg.host,
        port=cfg.port,
        threads=cfg.wsgi_threads,
        connection_limit=cfg.wsgi_connection_limit,
        channel_timeout=cfg.wsgi_channel_timeout,
        # Disable Waitress's identity header to avoid leaking server
        # implementation details in HTTP responses (defense-in-depth).
        ident=None,
    )


if __name__ == "__main__":
    main()
