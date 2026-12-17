"""Módulo de Intelligence Gathering para CyberAudit Pro."""

from cyberaudit.modules.intelligence.tech_detector import TechDetectorModule
from cyberaudit.modules.intelligence.scraper import ScraperModule
from cyberaudit.modules.intelligence.monitor import MonitorModule

__all__ = [
    "TechDetectorModule",
    "ScraperModule",
    "MonitorModule",
]

# Mapeo de módulos de inteligencia
INTELLIGENCE_MODULES = {
    "tech_detector": TechDetectorModule,
    "scraper": ScraperModule,
    "monitor": MonitorModule,
}

INTELLIGENCE_MODULE_ORDER = ["tech_detector", "scraper", "monitor"]