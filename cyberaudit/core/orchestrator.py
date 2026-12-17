"""Orquestador principal de CyberAudit Pro."""

import asyncio
import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict

from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger, setup_logging
from cyberaudit.db.database import get_database, ScanStatus, FindingSeverity, ScoredResult
from cyberaudit.modules.security import SECURITY_MODULES, SECURITY_MODULE_ORDER
from cyberaudit.modules.quality import QUALITY_MODULES, QUALITY_MODULE_ORDER
from cyberaudit.modules.intelligence import INTELLIGENCE_MODULES, INTELLIGENCE_MODULE_ORDER

logger = get_logger("orchestrator")


@dataclass
class ScanConfig:
    """Configuración de un escaneo."""
    target_url: str
    modules: List[str]
    config_overrides: Dict[str, Any] = None


class ScanOrchestrator:
    """Orquesta la ejecución de módulos de auditoría."""

    def __init__(self, config_path: str = "config.yaml"):
        self.config = get_config()
        self.db = get_database()
        self.scan_id: Optional[int] = None
        self.target_url: str = ""
        self.modules_to_run: List[str] = []
        self.results: Dict[str, Any] = {}

    async def run_scan(self, scan_config: ScanConfig) -> int:
        """Ejecuta un escaneo completo."""
        self.target_url = scan_config.target_url
        self.modules_to_run = scan_config.modules

        # Crear escaneo en BD
        self.scan_id = self.db.create_scan(
            target_url=self.target_url,
            modules=self.modules_to_run,
            config_snapshot=scan_config.config_overrides or {}
        )

        logger.info(f"Iniciando escaneo ID={self.scan_id} para {self.target_url}")

        try:
            # Ejecutar módulos en orden
            for module_name in self.modules_to_run:
                if module_name in SECURITY_MODULES:
                    await self._run_module(module_name, scan_config.config_overrides)
                elif module_name in QUALITY_MODULES:
                    await self._run_module(module_name, scan_config.config_overrides)
                elif module_name in INTELLIGENCE_MODULES:
                    await self._run_module(module_name, scan_config.config_overrides)
                else:
                    logger.warning(f"Módulo desconocido: {module_name}")

            # Calcular scores
            self._calculate_scores()

            # Marcar como completado
            self.db.update_scan_status(self.scan_id, ScanStatus.COMPLETED)
            logger.info(f"Escaneo {self.scan_id} completado exitosamente")

        except Exception as e:
            logger.error(f"Error en escaneo {self.scan_id}: {e}")
            self.db.update_scan_status(self.scan_id, ScanStatus.FAILED, error=str(e))
            raise

        return self.scan_id

    async def _run_module(self, module_name: str, config_overrides: Dict | None) -> None:
        """Ejecuta un módulo individual."""
        # Buscar clase de módulo en el diccionario correspondiente
        if module_name in SECURITY_MODULES:
            module_class = SECURITY_MODULES[module_name]
        elif module_name in QUALITY_MODULES:
            module_class = QUALITY_MODULES[module_name]
        elif module_name in INTELLIGENCE_MODULES:
            module_class = INTELLIGENCE_MODULES[module_name]
        else:
            raise ValueError(f"Módulo no encontrado: {module_name}")

        module = module_class(
            scan_id=self.scan_id,
            target_url=self.target_url,
            config_override=config_overrides
        )

        logger.info(f"Ejecutando módulo: {module_name}")
        result = await module.run()

        # Guardar hallazgos en BD
        if result.findings:
            self.db.add_findings_bulk(result.findings)
            logger.debug(f"Módulo {module_name}: {len(result.findings)} hallazgos guardados")

        if result.technologies:
            for tech in result.technologies:
                self.db.add_technology(tech)

        if result.pages:
            for page in result.pages:
                self.db.add_page(page)

        # Guardar metadatos del módulo
        self.results[module_name] = {
            "success": result.success,
            "findings_count": len(result.findings),
            "technologies_count": len(result.technologies),
            "pages_count": len(result.pages),
            "duration_seconds": result.duration_seconds,
            "error": result.error,
            "metadata": result.metadata,
        }

        if not result.success:
            logger.warning(f"Módulo {module_name} falló: {result.error}")

    def _calculate_scores(self) -> None:
        """Calcula scores de seguridad, calidad e inteligencia."""
        findings = self.db.get_findings(self.scan_id)

        # Contar por severidad
        counts = {s: 0 for s in FindingSeverity}
        for f in findings:
            counts[f.severity] += 1

        # Security Score
        security_config = self.config.scoring.security
        security_score = security_config.base_score

        # Penalizar por puertos abiertos (hallazgos de open_port)
        open_ports = sum(1 for f in findings if f.category == "open_port")
        security_score -= open_ports * security_config.open_port_penalty

        # Penalizar por vulnerabilidades
        security_score -= counts[FindingSeverity.CRITICAL] * security_config.critical_vuln_penalty
        security_score -= counts[FindingSeverity.HIGH] * security_config.critical_vuln_penalty  # HIGH también crítico
        security_score -= counts[FindingSeverity.MEDIUM] * security_config.medium_vuln_penalty

        # Penalizar SSL débil
        weak_ssl = sum(1 for f in findings if f.category in ["weak_tls_version", "weak_cipher", "cert_expired", "cert_expiring_soon"])
        security_score -= weak_ssl * security_config.weak_ssl_penalty

        # Penalizar headers faltantes
        missing_headers = sum(1 for f in findings if f.category == "missing_security_header")
        security_score -= missing_headers * security_config.missing_header_penalty

        security_score = max(0, min(100, security_score))

        # Quality Score
        quality_config = self.config.scoring.quality
        quality_score = quality_config.base_score

        # Penalizar enlaces rotos
        broken_links = sum(1 for f in findings if f.category == "broken_link")
        quality_score -= broken_links * quality_config.broken_link_penalty

        # Penalizar errores JavaScript
        js_errors = sum(1 for f in findings if f.category in ["js_console_error", "page_error"])
        quality_score -= js_errors * quality_config.js_error_penalty

        # Penalizar formularios que fallan
        failed_forms = sum(1 for f in findings if f.category in ["form_submission_failed", "form_issues"])
        quality_score -= failed_forms * quality_config.failed_form_penalty

        # Penalizar imágenes rotas
        broken_images = sum(1 for f in findings if f.category == "network_error" and "imagen" in f.description.lower())
        quality_score -= broken_images * quality_config.broken_image_penalty

        # Penalizar carga lenta
        slow_pages = sum(1 for f in findings if f.category in ["slow_page", "slow_link"])
        quality_score -= slow_pages * quality_config.slow_load_penalty_per_sec

        quality_score = max(0, min(100, quality_score))

        # Intelligence Score
        intelligence_config = self.config.scoring.intelligence
        intelligence_score = intelligence_config.base_score

        tech_count = len(self.db.get_technologies(self.scan_id))
        intelligence_score += tech_count * intelligence_config.tech_detected_bonus

        intelligence_score = min(intelligence_config.max_score, intelligence_score)

        # Guardar scores
        scores = ScoredResult(
            scan_id=self.scan_id,
            security_score=security_score,
            quality_score=quality_score,
            intelligence_score=intelligence_score,
            total_findings=len(findings),
            critical_count=counts[FindingSeverity.CRITICAL],
            high_count=counts[FindingSeverity.HIGH],
            medium_count=counts[FindingSeverity.MEDIUM],
            low_count=counts[FindingSeverity.LOW],
            info_count=counts[FindingSeverity.INFO],
        )
        self.db.save_scores(scores)

        logger.info(f"Scores calculados - Security: {security_score}, Quality: {quality_score}, Intelligence: {intelligence_score}")


async def run_audit(target_url: str, modules: List[str] | None = None, config_overrides: Dict | None = None) -> int:
    """Función de conveniencia para ejecutar auditoría."""
    if modules is None:
        # Por defecto: todos los módulos de security + quality
        modules = SECURITY_MODULE_ORDER + QUALITY_MODULE_ORDER

    orchestrator = ScanOrchestrator()
    scan_config = ScanConfig(
        target_url=target_url,
        modules=modules,
        config_overrides=config_overrides
    )
    return await orchestrator.run_scan(scan_config)


def run_audit_sync(target_url: str, modules: List[str] | None = None, config_overrides: Dict | None = None) -> int:
    """Versión síncrona para CLI."""
    return asyncio.run(run_audit(target_url, modules, config_overrides))