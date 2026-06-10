import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


def _attach_file_handler(logger: logging.Logger, path: Path, formatter: logging.Formatter) -> None:
    if any(isinstance(h, RotatingFileHandler) and Path(getattr(h, "baseFilename", "")) == path for h in logger.handlers):
        return
    fh = RotatingFileHandler(path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
    fh.setFormatter(formatter)
    logger.addHandler(fh)


def setup_logging() -> logging.Logger:
    logs_dir = Path(__file__).resolve().parents[2] / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("vpn_management")
    logger.setLevel(logging.INFO)

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    _attach_file_handler(logger, logs_dir / "app.log", formatter)

    # Дополнительные целевые логи по ТЗ (пишем общий поток в отдельные файлы).
    for fname in ("security.log", "database.log", "openvpn.log", "api.log"):
        _attach_file_handler(logger, logs_dir / fname, formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    return logger
