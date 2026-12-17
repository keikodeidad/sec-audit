"""Configuración de logging para CyberAudit Pro."""

import sys
import logging
from pathlib import Path
from loguru import logger
from cyberaudit.core.config import get_config, LoggingConfig


def setup_logging(config: LoggingConfig | None = None) -> None:
    """Configura el sistema de logging."""
    if config is None:
        config = get_config().logging

    # Remover handler por defecto
    logger.remove()

    # Crear directorio de logs si no existe
    log_file = Path(config.file_path)
    log_file.parent.mkdir(parents=True, exist_ok=True)

    # Handler para consola (stdout)
    logger.add(
        sys.stdout,
        format=config.format,
        level=config.level,
        colorize=True,
        backtrace=True,
        diagnose=True,
    )

    # Handler para archivo con rotación
    logger.add(
        config.file_path,
        format=config.format,
        level=config.level,
        rotation=config.rotation,
        retention=config.retention,
        compression=config.compression,
        backtrace=True,
        diagnose=True,
        encoding="utf-8",
    )

    logger.info(f"Logging configurado - Nivel: {config.level}, Archivo: {config.file_path}")

    # Configurar interceptación de logging estándar
    _setup_stdlib_logging()


def _setup_stdlib_logging() -> None:
    """Configura interceptación de logging estándar."""
    class InterceptHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            try:
                level = logger.level(record.levelname).name
            except ValueError:
                level = record.levelno

            # Obtener caller
            frame, depth = logging.currentframe(), 2
            while frame.f_code.co_filename == logging.__file__:
                frame = frame.f_back
                depth += 1

            logger.opt(depth=depth, exception=record.exc_info).log(level, record.getMessage())

    # Reemplazar handlers de root logger
    logging.basicConfig(handlers=[InterceptHandler()], level=0, force=True)

    # Silenciar loggers ruidosos
    for name in ["asyncio", "aiohttp", "playwright", "urllib3", "httpx"]:
        logging.getLogger(name).setLevel(logging.WARNING)


def get_logger(name: str):
    """Obtiene un logger con contexto."""
    return logger.bind(module=name)