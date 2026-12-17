"""Módulo de Quality Testing para CyberAudit Pro."""

from cyberaudit.modules.quality.crawler import CrawlerModule
from cyberaudit.modules.quality.bug_hunter import BugHunterModule
from cyberaudit.modules.quality.link_checker import LinkCheckerModule
from cyberaudit.modules.quality.form_tester import FormTesterModule

__all__ = [
    "CrawlerModule",
    "BugHunterModule",
    "LinkCheckerModule",
    "FormTesterModule",
]

# Mapeo de módulos de calidad
QUALITY_MODULES = {
    "crawler": CrawlerModule,
    "bug_hunter": BugHunterModule,
    "link_checker": LinkCheckerModule,
    "form_tester": FormTesterModule,
}

QUALITY_MODULE_ORDER = ["crawler", "bug_hunter", "link_checker", "form_tester"]