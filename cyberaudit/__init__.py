"""CyberAudit Pro - Plataforma Integral de Auditoría Web."""

__version__ = "1.0.0"
__author__ = "CyberAudit Pro Team"
__license__ = "MIT"

from cyberaudit.core.config import get_config, load_config
from cyberaudit.core.orchestrator import run_audit, run_audit_sync

__all__ = [
    "get_config",
    "load_config",
    "run_audit",
    "run_audit_sync",
]