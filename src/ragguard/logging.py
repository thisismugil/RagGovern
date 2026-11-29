import logging

from .config import LogSettings
from .evidence import redact


def assessment_logger(settings: LogSettings) -> logging.Logger:
    logger = logging.Logger("ragguard", level=settings.level)
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    logger.addHandler(handler)
    return logger


def log_event(logger: logging.Logger, message: str) -> None:
    logger.info("%s", redact(message))
