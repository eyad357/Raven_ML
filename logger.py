"""
Raven Malware Engine — Logger
================================
Configures the root logger with a consistent format.
Call setup_logger() once at application startup (pipeline.py and api_server.py
both call it; subsequent calls are no-ops because basicConfig is idempotent).
"""

import logging


def setup_logger(level: int = logging.INFO) -> None:
    """
    Configure the root logger.

    Parameters
    ----------
    level : int
        Logging level (default: logging.INFO).
    """
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )