"""Logging setup: console + rotating file in data/."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from .config import DATA_DIR


def configure_logging() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("netscope")
    if logger.handlers:
        return

    logger.setLevel(logging.INFO)
    logger.propagate = False

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        DATA_DIR / "netscope.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(fmt)
    logger.addHandler(console_handler)
