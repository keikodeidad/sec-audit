"""Módulo de Security Testing para CyberAudit Pro."""

from cyberaudit.modules.security.port_scanner import PortScannerModule
from cyberaudit.modules.security.vuln_scanner import VulnerabilityScannerModule
from cyberaudit.modules.security.ssl_checker import SSLCheckerModule
from cyberaudit.modules.security.headers_analyzer import HeadersAnalyzerModule

__all__ = [
    "PortScannerModule",
    "VulnerabilityScannerModule",
    "SSLCheckerModule",
    "HeadersAnalyzerModule",
]

# Mapeo de módulos de seguridad
SECURITY_MODULES = {
    "port_scanner": PortScannerModule,
    "vulnerability_scanner": VulnerabilityScannerModule,
    "ssl_checker": SSLCheckerModule,
    "headers_analyzer": HeadersAnalyzerModule,
}

SECURITY_MODULE_ORDER = [
    "port_scanner",
    "ssl_checker",
    "headers_analyzer",
    "vulnerability_scanner",
]