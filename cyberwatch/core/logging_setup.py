"""Logging to a rotating file, plus warnings on the console."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


def setup_logging(log_dir: Path, *, verbose: bool = False) -> Path:
    """Configure the root logger and return the log file path."""
    log_file = log_dir / "cyberwatch.log"
    file_handler = RotatingFileHandler(
        log_file, maxBytes=2_000_000, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    )
    console = logging.StreamHandler()
    console.setLevel(logging.DEBUG if verbose else logging.ERROR)
    console.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))

    logging.basicConfig(level=logging.INFO, handlers=[file_handler, console], force=True)
    logging.getLogger("cyberwatch").setLevel(logging.DEBUG if verbose else logging.INFO)
    # One INFO line per request would drown our own messages.
    for noisy in ("httpx", "httpcore", "hpack"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    # It reports every page without an article as an error. We already do.
    logging.getLogger("trafilatura").setLevel(logging.CRITICAL)
    return log_file
