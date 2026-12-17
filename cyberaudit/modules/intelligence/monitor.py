"""Módulo de Monitor de cambios para CyberAudit Pro."""

import asyncio
import hashlib
import json
import difflib
from typing import List, Dict, Any, Optional, Set
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from playwright.async_api import Page, Response

from cyberaudit.core.base import IntelligenceModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity, Technology, get_database
from cyberaudit.utils import normalize_url


@dataclass
class SiteSnapshot:
    """Snapshot de un sitio en un momento dado."""
    url: str
    timestamp: datetime
    html: str
    html_hash: str
    status_code: int
    headers: Dict[str, str]
    technologies: List[Dict]
    content_length: int
    title: str
    links: List[str]
    scripts: List[str]
    forms_count: int


@dataclass
class ChangeDetection:
    """Detección de cambio entre snapshots."""
    change_type: str  # content, structure, technology, header, status
    severity: str  # critical, high, medium, low, info
    description: str
    details: Dict[str, Any]
    old_value: Optional[str] = None
    new_value: Optional[str] = None


class MonitorModule(IntelligenceModule):
    """Monitor de cambios en sitios web a lo largo del tiempo."""

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        super().__init__(scan_id, target_url, config_override)
        self.page: Optional[Page] = None
        self.current_snapshot: Optional[SiteSnapshot] = None
        self.previous_snapshot: Optional[SiteSnapshot] = None
        self.changes: List[ChangeDetection] = []

    @property
    def module_name(self) -> str:
        return "monitor"

    async def run(self):
        self.logger.info(f"Iniciando Monitor en: {self.target_url}")

        if not self._is_enabled("intelligence.monitor"):
            self.logger.info("Monitor deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        config = self._get_config("intelligence.monitor")

        try:
            # Cargar snapshot anterior de BD
            await self._load_previous_snapshot()

            # Inicializar navegador
            await self._init_browser()

            # Capturar snapshot actual
            await self._capture_current_snapshot()

            # Comparar con snapshot anterior
            if self.previous_snapshot:
                await self._compare_snapshots(config)

            # Guardar snapshot actual
            await self._save_current_snapshot()

            # Procesar cambios y crear hallazgos
            self._process_changes()

            self.result.metadata = {
                "changes_detected": len(self.changes),
                "critical_changes": sum(1 for c in self.changes if c.severity == "critical"),
                "high_changes": sum(1 for c in self.changes if c.severity == "high"),
                "has_previous_snapshot": self.previous_snapshot is not None,
                "current_snapshot_time": self.current_snapshot.timestamp.isoformat() if self.current_snapshot else None,
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Monitor completado: {len(self.changes)} cambios detectados")

        except Exception as e:
            self.logger.error(f"Error en Monitor: {e}")
            self.result.mark_completed(success=False, error=str(e))
        finally:
            await self._close_browser()

        return self.result

    async def _load_previous_snapshot(self):
        """Carga el snapshot anterior más reciente de la BD."""
        db = get_database()

        # Buscar en findings de tipo 'monitor_snapshot' o tabla dedicada
        # Por ahora buscar en findings del mismo scan_id anterior
        scans = db.get_scans(limit=10)
        for scan in scans:
            if scan.target_url == self.target_url and scan.id != self.scan_id:
                # Buscar snapshot en findings de ese scan
                findings = db.get_findings(scan.id)
                for f in findings:
                    if f.category == "monitor_snapshot" and f.evidence:
                        try:
                            import json
                            data = json.loads(f.evidence)
                            self.previous_snapshot = SiteSnapshot(
                                url=data["url"],
                                timestamp=datetime.fromisoformat(data["timestamp"]),
                                html=data["html"],
                                html_hash=data["html_hash"],
                                status_code=data["status_code"],
                                headers=data["headers"],
                                technologies=data["technologies"],
                                content_length=data["content_length"],
                                title=data["title"],
                                links=data["links"],
                                scripts=data["scripts"],
                                forms_count=data["forms_count"],
                            )
                            self.logger.info(f"Snapshot anterior encontrado: {self.previous_snapshot.timestamp}")
                            return
                        except Exception:
                            pass

    async def _init_browser(self):
        """Inicializa navegador Playwright."""
        from playwright.async_api import async_playwright

        playwright = await async_playwright().start()
        browser = await playwright.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled", "--no-sandbox"]
        )
        context = await browser.new_context(
            user_agent=self.config.app.user_agent,
            viewport={"width": 1280, "height": 720},
            ignore_https_errors=True,
        )
        self.page = await context.new_page()

        self._playwright = playwright
        self._browser = browser
        self._context = context

    async def _capture_current_snapshot(self):
        """Captura snapshot completo del sitio actual."""
        if not self.page:
            return

        try:
            response = await self.page.goto(self.target_url, wait_until="networkidle", timeout=30000)
            if not response:
                return

            html = await self.page.content()
            html_hash = hashlib.sha256(html.encode()).hexdigest()

            # Extraer tecnologías (usar tech_detector o análisis rápido)
            technologies = await self._quick_tech_detection()

            # Extraer enlaces
            links = await self._extract_all_links()

            # Extraer scripts
            scripts = await self._extract_scripts()

            # Contar formularios
            forms = await self.page.query_selector_all("form")
            forms_count = len(forms)

            self.current_snapshot = SiteSnapshot(
                url=self.target_url,
                timestamp=datetime.utcnow(),
                html=html,
                html_hash=html_hash,
                status_code=response.status,
                headers=dict(response.headers),
                technologies=technologies,
                content_length=len(html.encode()),
                title=await self.page.title(),
                links=links,
                scripts=scripts,
                forms_count=forms_count,
            )

        except Exception as e:
            self.logger.error(f"Error capturando snapshot: {e}")
            raise

    async def _quick_tech_detection(self) -> List[Dict]:
        """Detección rápida de tecnologías para snapshot."""
        techs = []

        if not self.page:
            return techs

        try:
            html = await self.page.content()
            headers = dict(await self.page.evaluate("() => Object.fromEntries([...document.querySelectorAll('meta')].map(m => [m.name || m.httpEquiv, m.content]))"))

            # Verificaciones rápidas
            checks = {
                "WordPress": ("wp-content" in html or "wp-includes" in html, "cms"),
                "React": ("data-reactroot" in html or "react.development.js" in html or "react.production.min.js" in html, "framework"),
                "Vue.js": ("data-v-" in html or "vue.js" in html, "framework"),
                "Angular": ("ng-version" in html or "angular.js" in html, "framework"),
                "jQuery": ("jquery" in html.lower(), "javascript"),
                "Bootstrap": ("bootstrap" in html.lower(), "css_framework"),
                "Google Analytics": ("google-analytics.com" in html or "gtag(" in html, "analytics"),
                "Google Tag Manager": ("googletagmanager.com" in html, "analytics"),
                "Cloudflare": (any("cloudflare" in str(v).lower() for v in headers.values()), "cdn"),
            }

            for name, (detected, category) in checks.items():
                if detected:
                    techs.append({
                        "name": name,
                        "category": category,
                        "detected_at": datetime.utcnow().isoformat(),
                    })

        except Exception:
            pass

        return techs

    async def _extract_all_links(self) -> List[str]:
        """Extrae todos los enlaces de la página."""
        links = []
        try:
            anchors = await self.page.query_selector_all("a[href]")
            for a in anchors:
                href = await a.get_attribute("href")
                if href:
                    from urllib.parse import urljoin
                    absolute = urljoin(self.target_url, href)
                    links.append(absolute)
        except Exception:
            pass
        return list(set(links))

    async def _extract_scripts(self) -> List[str]:
        """Extrae scripts de la página."""
        scripts = []
        try:
            script_elements = await self.page.query_selector_all("script[src]")
            for s in script_elements:
                src = await s.get_attribute("src")
                if src:
                    scripts.append(src)
        except Exception:
            pass
        return scripts

    async def _compare_snapshots(self, config):
        """Compara snapshot actual con anterior y detecta cambios."""
        if not self.previous_snapshot or not self.current_snapshot:
            return

        old = self.previous_snapshot
        new = self.current_snapshot

        diff_threshold = self._get_config("intelligence.monitor.diff_threshold_percent", 5.0)
        detect_content = self._get_config("intelligence.monitor.detect_content_changes", True)
        detect_structure = self._get_config("intelligence.monitor.detect_structure_changes", True)
        detect_tech = self._get_config("intelligence.monitor.detect_technology_changes", True)
        alert_critical = self._get_config("intelligence.monitor.alert_on_critical_changes", True)

        # 1. Cambio en contenido (hash HTML)
        if detect_content and old.html_hash != new.html_hash:
            # Calcular similitud
            similarity = self._calculate_similarity(old.html, new.html)
            change_pct = (1 - similarity) * 100

            if change_pct >= diff_threshold:
                severity = "high" if change_pct > 50 else "medium" if change_pct > 20 else "low"
                self.changes.append(ChangeDetection(
                    change_type="content",
                    severity=severity,
                    description=f"Contenido HTML cambió {change_pct:.1f}%",
                    details={
                        "similarity": similarity,
                        "change_percent": change_pct,
                        "old_length": len(old.html),
                        "new_length": len(new.html),
                    },
                    old_value=old.html_hash[:16],
                    new_value=new.html_hash[:16],
                ))

        # 2. Cambio en status code
        if old.status_code != new.status_code:
            severity = "critical" if new.status_code >= 500 else "high" if new.status_code >= 400 else "medium"
            self.changes.append(ChangeDetection(
                change_type="status",
                severity=severity,
                description=f"Código de estado cambió: {old.status_code} → {new.status_code}",
                details={
                    "old_status": old.status_code,
                    "new_status": new.status_code,
                },
                old_value=str(old.status_code),
                new_value=str(new.status_code),
            ))

        # 3. Cambios en headers críticos
        critical_headers = ["content-type", "server", "x-powered-by", "strict-transport-security",
                           "content-security-policy", "x-frame-options"]
        for h in critical_headers:
            old_val = old.headers.get(h, "")
            new_val = new.headers.get(h, "")
            if old_val != new_val:
                severity = "medium" if h in ["strict-transport-security", "content-security-policy"] else "low"
                self.changes.append(ChangeDetection(
                    change_type="header",
                    severity=severity,
                    description=f"Header '{h}' cambió",
                    details={"header": h},
                    old_value=old_val[:100],
                    new_value=new_val[:100],
                ))

        # 4. Cambios en tecnologías detectadas
        if detect_tech:
            old_techs = {t["name"] for t in old.technologies}
            new_techs = {t["name"] for t in new.technologies}

            added = new_techs - old_techs
            removed = old_techs - new_techs

            for tech in added:
                self.changes.append(ChangeDetection(
                    change_type="technology_added",
                    severity="medium",
                    description=f"Nueva tecnología detectada: {tech}",
                    details={"technology": tech, "category": next((t["category"] for t in new.technologies if t["name"] == tech), "unknown")},
                    new_value=tech,
                ))

            for tech in removed:
                self.changes.append(ChangeDetection(
                    change_type="technology_removed",
                    severity="high",
                    description=f"Tecnología ya no detectada: {tech}",
                    details={"technology": tech},
                    old_value=tech,
                ))

        # 5. Cambios en estructura (título, número de enlaces, scripts, formularios)
        if detect_structure:
            if old.title != new.title:
                self.changes.append(ChangeDetection(
                    change_type="structure",
                    severity="low",
                    description=f"Título de página cambió",
                    details={},
                    old_value=old.title[:100],
                    new_value=new.title[:100],
                ))

            # Cambios significativos en conteos
            if abs(len(old.links) - len(new.links)) > max(5, len(old.links) * 0.2):
                self.changes.append(ChangeDetection(
                    change_type="structure",
                    severity="low",
                    description=f"Número de enlaces cambió significativamente: {len(old.links)} → {len(new.links)}",
                    details={"old_count": len(old.links), "new_count": len(new.links)},
                ))

            if abs(len(old.scripts) - len(new.scripts)) > 3:
                self.changes.append(ChangeDetection(
                    change_type="structure",
                    severity="low",
                    description=f"Número de scripts cambió: {len(old.scripts)} → {len(new.scripts)}",
                    details={"old_count": len(old.scripts), "new_count": len(new.scripts)},
                ))

            if old.forms_count != new.forms_count:
                self.changes.append(ChangeDetection(
                    change_type="structure",
                    severity="medium",
                    description=f"Número de formularios cambió: {old.forms_count} → {new.forms_count}",
                    details={"old_count": old.forms_count, "new_count": new.forms_count},
                ))

        # 6. Diff detallado de contenido (si cambio es grande)
        if detect_content and old.html_hash != new.html_hash:
            diff = self._generate_html_diff(old.html, new.html)
            if diff:
                self.changes.append(ChangeDetection(
                    change_type="content_diff",
                    severity="info",
                    description="Diff detallado de cambios en HTML",
                    details={"diff_lines": diff[:50]},  # Limitar a 50 líneas
                ))

    def _calculate_similarity(self, text1: str, text2: str) -> float:
        """Calcula similitud entre dos textos (0-1)."""
        if not text1 and not text2:
            return 1.0
        if not text1 or not text2:
            return 0.0

        # Usar SequenceMatcher para similitud
        matcher = difflib.SequenceMatcher(None, text1, text2)
        return matcher.ratio()

    def _generate_html_diff(self, old_html: str, new_html: str) -> List[str]:
        """Genera diff legible entre dos HTMLs."""
        try:
            old_lines = old_html.split("\n")
            new_lines = new_html.split("\n")
            diff = list(difflib.unified_diff(old_lines, new_lines, lineterm="", n=3))
            # Filtrar solo líneas que cambian (+ o -)
            changes = [line for line in diff if line.startswith("+") or line.startswith("-")]
            return changes[:100]  # Limitar
        except Exception:
            return []

    async def _save_current_snapshot(self):
        """Guarda snapshot actual en BD como finding."""
        if not self.current_snapshot:
            return

        import json
        evidence = {
            "url": self.current_snapshot.url,
            "timestamp": self.current_snapshot.timestamp.isoformat(),
            "html": self.current_snapshot.html,
            "html_hash": self.current_snapshot.html_hash,
            "status_code": self.current_snapshot.status_code,
            "headers": self.current_snapshot.headers,
            "technologies": self.current_snapshot.technologies,
            "content_length": self.current_snapshot.content_length,
            "title": self.current_snapshot.title,
            "links": self.current_snapshot.links,
            "scripts": self.current_snapshot.scripts,
            "forms_count": self.current_snapshot.forms_count,
        }

        self.add_finding(
            category="monitor_snapshot",
            title=f"Snapshot de monitoreo: {self.target_url}",
            description=f"Snapshot capturado el {self.current_snapshot.timestamp.strftime('%Y-%m-%d %H:%M:%S')}",
            severity=FindingSeverity.INFO,
            evidence=json.dumps(evidence),
            recommendation="Este snapshot se usa para comparaciones futuras en el módulo Monitor.",
        )

    def _process_changes(self):
        """Procesa cambios detectados y crea hallazgos."""
        for change in self.changes:
            severity_map = {
                "critical": FindingSeverity.CRITICAL,
                "high": FindingSeverity.HIGH,
                "medium": FindingSeverity.MEDIUM,
                "low": FindingSeverity.LOW,
                "info": FindingSeverity.INFO,
            }

            self.add_finding(
                category=f"monitor_{change.change_type}",
                title=f"Cambio detectado: {change.description}",
                description=change.description,
                severity=severity_map.get(change.severity, FindingSeverity.INFO),
                evidence={
                    "change_type": change.change_type,
                    "details": change.details,
                    "old_value": change.old_value,
                    "new_value": change.new_value,
                    "previous_snapshot_time": self.previous_snapshot.timestamp.isoformat() if self.previous_snapshot else None,
                    "current_snapshot_time": self.current_snapshot.timestamp.isoformat() if self.current_snapshot else None,
                },
                recommendation=self._get_change_recommendation(change),
            )

    def _get_change_recommendation(self, change: ChangeDetection) -> str:
        """Genera recomendación según tipo de cambio."""
        recommendations = {
            "content": "Revisar cambios en contenido. Verificar si son intencionales o indican compromiso.",
            "status": "Verificar disponibilidad del sitio. Revisar logs del servidor si hay errores 5xx.",
            "header": "Revisar configuración de headers de seguridad. Asegurar que cambios no reducen seguridad.",
            "technology_added": "Verificar que la nueva tecnología sea intencional y segura.",
            "technology_removed": "Investigar por qué se eliminó tecnología. Puede indicar migración o problema.",
            "structure": "Revisar cambios en estructura. Verificar rediseños o inyección de contenido.",
            "content_diff": "Analizar diff detallado para entender naturaleza de cambios.",
        }
        return recommendations.get(change.change_type, "Revisar cambio detectado y verificar legitimidad.")

    async def _close_browser(self):
        """Cierra navegador."""
        if hasattr(self, '_context') and self._context:
            await self._context.close()
        if hasattr(self, '_browser') and self._browser:
            await self._browser.close()
        if hasattr(self, '_playwright') and self._playwright:
            await self._playwright.stop()