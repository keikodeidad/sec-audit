"""Módulo de Bug Hunter para CyberAudit Pro."""

import asyncio
import base64
from typing import List, Dict, Any, Optional
from datetime import datetime
from dataclasses import dataclass, field
from pathlib import Path

from playwright.async_api import Page, ConsoleMessage, Request, Response

from cyberaudit.core.base import QualityModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity
from cyberaudit.utils import sanitize_filename


@dataclass
class BugEvidence:
    """Evidencia de un bug encontrado."""
    type: str  # console_error, network_error, page_error, screenshot
    url: str
    message: str
    stack_trace: Optional[str] = None
    request_url: Optional[str] = None
    response_status: Optional[int] = None
    screenshot_path: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)


class BugHunterModule(QualityModule):
    """Detector de bugs funcionales, errores JavaScript y fallos de red."""

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        super().__init__(scan_id, target_url, config_override)
        self.evidence_list: List[BugEvidence] = []
        self.page: Optional[Page] = None
        self.screenshots_dir: Path = Path("data/screenshots")
        self.screenshots_dir.mkdir(parents=True, exist_ok=True)

    @property
    def module_name(self) -> str:
        return "bug_hunter"

    async def run(self):
        self.logger.info(f"Iniciando Bug Hunter en: {self.target_url}")

        if not self._is_enabled("quality.bug_hunter"):
            self.logger.info("Bug Hunter deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        config = self._get_config("quality.bug_hunter")

        try:
            # Inicializar página (reutilizar contexto del crawler o crear nuevo)
            await self._init_page()

            # Configurar listeners
            self._setup_listeners()

            # Navegar y analizar
            await self._analyze_target(config)

            # Procesar evidencia y crear hallazgos
            self._process_evidence()

            self.result.metadata = {
                "console_errors": len([e for e in self.evidence_list if e.type == "console_error"]),
                "network_errors": len([e for e in self.evidence_list if e.type == "network_error"]),
                "page_errors": len([e for e in self.evidence_list if e.type == "page_error"]),
                "screenshots_taken": len([e for e in self.evidence_list if e.screenshot_path]),
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Bug Hunter completado: {len(self.evidence_list)} evidencias")

        except Exception as e:
            self.logger.error(f"Error en Bug Hunter: {e}")
            self.result.mark_completed(success=False, error=str(e))

        return self.result

    async def _init_page(self):
        """Inicializa página Playwright."""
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

        # Guardar referencias para cleanup
        self._playwright = playwright
        self._browser = browser
        self._context = context

    async def _analyze_target(self, config) -> None:
        """Analiza el objetivo principal y páginas vinculadas."""
        capture_console = self._get_config("quality.bug_hunter.capture_console_errors", True)
        capture_network = self._get_config("quality.bug_hunter.capture_network_failures", True)
        capture_screenshots = self._get_config("quality.bug_hunter.capture_screenshots", True)
        viewport_width = self._get_config("quality.bug_hunter.viewport_width", 1280)
        viewport_height = self._get_config("quality.bug_hunter.viewport_height", 720)

        # Navegar a página principal
        try:
            response = await self.page.goto(self.target_url, wait_until="networkidle", timeout=30000)
            if not response:
                self._add_evidence(BugEvidence(
                    type="page_error",
                    url=self.target_url,
                    message="No se recibió respuesta del servidor",
                ))
                return

            # Verificar status code
            if response.status >= 400:
                self._add_evidence(BugEvidence(
                    type="network_error",
                    url=self.target_url,
                    message=f"HTTP {response.status}: {response.status_text}",
                    response_status=response.status,
                ))

            # Tomar screenshot inicial
            if capture_screenshots:
                await self._take_screenshot("initial_load")

            # Esperar un poco para capturar errores de carga diferida
            await self.page.wait_for_timeout(3000)

            # Hacer scroll para activar lazy loading
            await self._scroll_page()

            # Verificar elementos que no cargaron
            await self._check_failed_elements()

        except Exception as e:
            self._add_evidence(BugEvidence(
                type="page_error",
                url=self.target_url,
                message=f"Error de navegación: {str(e)}",
                stack_trace=str(e),
            ))

    def _setup_listeners(self):
        """Configura event listeners para capturar errores."""
        if not self.page:
            return

        # Errores de consola
        self.page.on("console", self._on_console_message)

        # Errores de página (uncaught exceptions)
        self.page.on("pageerror", self._on_page_error)

        # Fallos de red
        self.page.on("requestfailed", self._on_request_failed)
        self.page.on("response", self._on_response)

    def _on_console_message(self, msg: ConsoleMessage):
        """Captura mensajes de consola."""
        if msg.type in ("error", "warning"):
            self._add_evidence(BugEvidence(
                type="console_error",
                url=self.page.url if self.page else self.target_url,
                message=f"[{msg.type.upper()}] {msg.text}",
                stack_trace="\n".join(msg.args) if hasattr(msg, 'args') else None,
            ))

    def _on_page_error(self, error: Exception):
        """Captura errores de página no manejados."""
        self._add_evidence(BugEvidence(
            type="page_error",
            url=self.page.url if self.page else self.target_url,
            message=str(error),
            stack_trace=getattr(error, 'stack', None),
        ))

    def _on_request_failed(self, request: Request):
        """Captura peticiones fallidas."""
        failure = request.failure
        if failure:
            self._add_evidence(BugEvidence(
                type="network_error",
                url=request.url,
                message=f"Request failed: {failure.get('errorText', 'Unknown error')}",
                request_url=request.url,
            ))

    def _on_response(self, response: Response):
        """Captura respuestas con error."""
        if response.status >= 400:
            # Solo registrar errores de recursos importantes (no favicon, etc.)
            if not self._is_ignorable_resource(response.url):
                self._add_evidence(BugEvidence(
                    type="network_error",
                    url=response.url,
                    message=f"HTTP {response.status}: {response.status_text}",
                    request_url=response.url,
                    response_status=response.status,
                ))

    def _is_ignorable_resource(self, url: str) -> bool:
        """Verifica si un recurso es ignorable (favicon, analytics, etc.)."""
        ignorable = [
            "favicon.ico",
            "analytics",
            "gtm.js",
            "googletagmanager",
            "facebook.net",
            "doubleclick.net",
            "hotjar.com",
            "intercom.io",
        ]
        return any(ign in url.lower() for ign in ignorable)

    async def _scroll_page(self):
        """Hace scroll para activar lazy loading."""
        try:
            # Scroll gradual
            for i in range(3):
                await self.page.evaluate(f"window.scrollTo(0, document.body.scrollHeight * {(i+1)/3})")
                await self.page.wait_for_timeout(1000)
            # Volver arriba
            await self.page.evaluate("window.scrollTo(0, 0)")
        except Exception:
            pass

    async def _check_failed_elements(self):
        """Verifica elementos que fallaron al cargar (imágenes, iframes, etc.)."""
        if not self.page:
            return

        # Imágenes rotas
        broken_images = await self.page.evaluate("""
            () => {
                const images = Array.from(document.images);
                return images
                    .filter(img => !img.complete || img.naturalWidth === 0)
                    .map(img => img.src);
            }
        """)

        for img_src in broken_images:
            self._add_evidence(BugEvidence(
                type="network_error",
                url=img_src,
                message="Imagen rota (no se pudo cargar)",
                request_url=img_src,
            ))

        # Iframes que fallaron
        failed_iframes = await self.page.evaluate("""
            () => {
                const iframes = Array.from(document.querySelectorAll('iframe'));
                return iframes
                    .filter(f => {
                        try { return !f.contentDocument || f.contentDocument.readyState !== 'complete'; }
                        catch { return true; } // Cross-origin
                    })
                    .map(f => f.src);
            }
        """)

        for iframe_src in failed_iframes:
            self._add_evidence(BugEvidence(
                type="network_error",
                url=iframe_src,
                message="Iframe no cargado correctamente",
                request_url=iframe_src,
            ))

    async def _take_screenshot(self, name: str) -> Optional[str]:
        """Toma screenshot y guarda en disco."""
        if not self.page:
            return None

        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"{sanitize_filename(name)}_{timestamp}.png"
            path = self.screenshots_dir / filename

            await self.page.screenshot(path=str(path), full_page=True)
            return str(path)
        except Exception as e:
            self.logger.debug(f"Error taking screenshot: {e}")
            return None

    def _add_evidence(self, evidence: BugEvidence):
        """Agrega evidencia a la lista."""
        self.evidence_list.append(evidence)

    def _process_evidence(self):
        """Procesa evidencia y crea hallazgos en BD."""
        # Agrupar por tipo
        console_errors = [e for e in self.evidence_list if e.type == "console_error"]
        network_errors = [e for e in self.evidence_list if e.type == "network_error"]
        page_errors = [e for e in self.evidence_list if e.type == "page_error"]

        # Hallazgos de errores de consola
        for err in console_errors:
            self.add_finding(
                category="js_console_error",
                title=f"Error de JavaScript en consola: {err.message[:100]}",
                description=f"Error capturado en consola del navegador: {err.message}",
                severity=FindingSeverity.MEDIUM,
                evidence={
                    "url": err.url,
                    "message": err.message,
                    "stack_trace": err.stack_trace,
                },
                recommendation="Revisar y corregir error de JavaScript. Verificar stack trace para localizar origen.",
            )

        # Hallazgos de errores de red
        # Agrupar por URL para no duplicar
        network_by_url = {}
        for err in network_errors:
            key = err.request_url or err.url
            if key not in network_by_url:
                network_by_url[key] = []
            network_by_url[key].append(err)

        for url, errors in network_by_url.items():
            statuses = [e.response_status for e in errors if e.response_status]
            status_str = f" (HTTP {statuses[0]})" if statuses else ""
            self.add_finding(
                category="network_error",
                title=f"Error de red: {url[:80]}{status_str}",
                description=f"Se detectaron {len(errors)} fallos de red para este recurso. Primer error: {errors[0].message}",
                severity=FindingSeverity.HIGH if any(s and s >= 500 for s in statuses) else FindingSeverity.MEDIUM,
                evidence={
                    "url": url,
                    "error_count": len(errors),
                    "status_codes": statuses,
                    "messages": [e.message for e in errors[:5]],
                },
                recommendation="Verificar disponibilidad del recurso. Corregir rutas rotas, CORS, o errores de servidor.",
            )

        # Hallazgos de errores de página
        for err in page_errors:
            self.add_finding(
                category="page_error",
                title=f"Error de página no manejado: {err.message[:100]}",
                description=f"Excepción JavaScript no capturada: {err.message}",
                severity=FindingSeverity.HIGH,
                evidence={
                    "url": err.url,
                    "message": err.message,
                    "stack_trace": err.stack_trace,
                },
                recommendation="Implementar manejo de errores global (window.onerror). Revisar stack trace.",
            )

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if hasattr(self, '_context') and self._context:
            await self._context.close()
        if hasattr(self, '_browser') and self._browser:
            await self._browser.close()
        if hasattr(self, '_playwright') and self._playwright:
            await self._playwright.stop()