"""Structured rotating file logger that never records labels, evidence, or raw features."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .common import WORK

LOGGER_NAME = "aegis"
MAX_BYTES = 1_000_000
BACKUP_COUNT = 3


def log_path(work: Path = WORK) -> Path:
    return Path(work) / "logs" / "aegis.log"


def setup_logging(work: Path = WORK, level: int = logging.INFO) -> logging.Logger:
    """Configure a UTF-8 rotating file handler under WORK/logs/aegis.log."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    target = log_path(work)
    target.parent.mkdir(parents=True, exist_ok=True)
    resolved = str(target.resolve())

    for handler in logger.handlers:
        if isinstance(handler, RotatingFileHandler) and handler.baseFilename == resolved:
            return logger

    # Drop handlers targeting a previous WORK directory.
    for handler in list(logger.handlers):
        if isinstance(handler, RotatingFileHandler):
            logger.removeHandler(handler)
            handler.close()

    handler = RotatingFileHandler(
        resolved,
        maxBytes=MAX_BYTES,
        backupCount=BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
    )
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger(LOGGER_NAME)


def close_logging() -> None:
    """Close and remove rotating file handlers (needed on Windows before temp cleanup)."""
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        if isinstance(handler, RotatingFileHandler):
            logger.removeHandler(handler)
            handler.close()
