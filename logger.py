"""
Raven Malware Engine — Logger
================================
Configures the root logger with a consistent structured format.

Call setup_logger() once at application startup — pipeline.py and
api_server.py both call it; the guard inside prevents double-configuration.

v2.0 (production hardening phase 2)
-------------------------------------
* Replaced bare basicConfig() with an explicit handler-and-formatter setup.
  basicConfig() is a no-op when any handler is already attached to the root
  logger (e.g. when pytest captures logs, or when the caller has already
  called logging.basicConfig() with a different level). This masked level
  changes: calling setup_logger(logging.DEBUG) after an earlier INFO call
  silently did nothing. The new implementation explicitly sets both the root
  logger level and the handler level, so the effective level is always
  updated even on subsequent calls.

* FORMAT unchanged — callers that parse log lines will not break.
"""

import logging
import sys

_LOG_FORMAT  = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_handler_installed = False


def setup_logger(level: int = logging.INFO) -> None:
    """
    Configure the root logger.

    Safe to call multiple times: installs the StreamHandler only once, but
    always updates the effective level on both the root logger and the
    handler so that a later call with DEBUG actually takes effect.

    Parameters
    ----------
    level : int
        Logging level (e.g. logging.DEBUG, logging.INFO).
    """
    global _handler_installed

    root = logging.getLogger()
    root.setLevel(level)

    if not _handler_installed:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT))
        root.addHandler(handler)
        _handler_installed = True
    else:
        # Update level on all existing handlers so subsequent calls with
        # a different level actually propagate.
        for h in root.handlers:
            h.setLevel(level)
