"""Clases base para módulos de CyberAudit Pro."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from datetime import datetime
from enum import Enum

from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity, Technology, Page, ScanStatus


class ModuleType(str, Enum):
    SECURITY = "security"
    QUALITY = "quality"
    INTELLIGENCE = "intelligence"


@dataclass
class ModuleResult:
    """Resultado de la ejecución de un módulo."""
    module_name: str
    module_type: ModuleType
    success: bool
    findings: List[Finding] = field(default_factory=list)
    technologies: List[Technology] = field(default_factory=list)
    pages: List[Page] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    started_at: datetime = field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    duration_seconds: float = 0.0

    def mark_completed(self, success: bool = True, error: str | None = None) -> None:
        self.completed_at = datetime.utcnow()
        self.duration_seconds = (self.completed_at - self.started_at).total_seconds()
        self.success = success
        self.error = error


class BaseModule(ABC):
    """Clase base para todos los módulos de auditoría."""

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        self.scan_id = scan_id
        self.target_url = target_url
        self.config = get_config()
        self.logger = get_logger(self.__class__.__name__)
        self.result = ModuleResult(
            module_name=self.__class__.__name__,
            module_type=self.module_type,
            success=False,
        )
        self._config_override = config_override or {}

    @property
    @abstractmethod
    def module_type(self) -> ModuleType:
        """Tipo de módulo."""
        pass

    @property
    @abstractmethod
    def module_name(self) -> str:
        """Nombre único del módulo."""
        pass

    @abstractmethod
    async def run(self) -> ModuleResult:
        """Ejecuta el módulo y retorna resultados."""
        pass

    def _is_enabled(self, config_path: str) -> bool:
        """Verifica si una configuración está habilitada."""
        keys = config_path.split(".")
        cfg = self.config
        for key in keys:
            cfg = getattr(cfg, key, None)
            if cfg is None:
                return False
        return getattr(cfg, "enabled", True)

    def _get_config(self, config_path: str, default: Any = None) -> Any:
        """Obtiene un valor de configuración por path."""
        keys = config_path.split(".")
        cfg = self.config
        for key in keys:
            cfg = getattr(cfg, key, None)
            if cfg is None:
                return default
        return cfg

    def add_finding(
        self,
        category: str,
        title: str,
        description: str,
        severity: FindingSeverity = FindingSeverity.INFO,
        evidence: Dict | None = None,
        recommendation: str = "",
        cvss_score: float | None = None,
        cwe_id: str | None = None,
    ) -> Finding:
        """Agrega un hallazgo al resultado."""
        import json
        finding = Finding(
            scan_id=self.scan_id,
            module=self.module_name,
            category=category,
            title=title,
            description=description,
            severity=severity,
            evidence=json.dumps(evidence) if evidence else "",
            recommendation=recommendation,
            cvss_score=cvss_score,
            cwe_id=cwe_id,
        )
        self.result.findings.append(finding)
        self.logger.debug(f"Hallazgo agregado: [{severity.value.upper()}] {title}")
        return finding

    def add_technology(
        self,
        name: str,
        category: str,
        version: str | None = None,
        confidence: float = 1.0,
        evidence: Dict | None = None,
    ) -> Technology:
        """Agrega una tecnología detectada."""
        import json
        tech = Technology(
            scan_id=self.scan_id,
            name=name,
            category=category,
            version=version,
            confidence=confidence,
            evidence=json.dumps(evidence) if evidence else "",
        )
        self.result.technologies.append(tech)
        self.logger.debug(f"Tecnología detectada: {name} ({category})")
        return tech

    def add_page(self, page: Page) -> Page:
        """Agrega una página rastreada."""
        self.result.pages.append(page)
        return page


class SecurityModule(BaseModule):
    """Clase base para módulos de seguridad."""

    @property
    def module_type(self) -> ModuleType:
        return ModuleType.SECURITY


class QualityModule(BaseModule):
    """Clase base para módulos de calidad."""

    @property
    def module_type(self) -> ModuleType:
        return ModuleType.QUALITY


class IntelligenceModule(BaseModule):
    """Clase base para módulos de inteligencia."""

    @property
    def module_type(self) -> ModuleType:
        return ModuleType.INTELLIGENCE