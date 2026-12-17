"""Módulo de Crawler recursivo para CyberAudit Pro."""

import asyncio
import re
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urljoin, urlparse, urldefrag
from datetime import datetime
from dataclasses import dataclass

from playwright.async_api import async_playwright, Page, Browser, BrowserContext, Response

from cyberaudit.core.base import QualityModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity, Page as DBPage
from cyberaudit.utils import normalize_url, is_same_domain, is_static_resource, validate_url


@dataclass
class CrawledPage:
    """Página rastreada con metadatos."""
    url: str
    title: str
    status_code: int
    content_type: str
    content_length: int
    load_time_ms: int
    depth: int
    parent_url: Optional[str]
    headers: Dict[str, str]
    cookies: Dict[str, str]
    html: str
    links: List[str]
    forms: List[Dict]
    scripts: List[str]
    images: List[str]


class CrawlerModule(QualityModule):
    """Crawler recursivo de sitios web usando Playwright."""

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        super().__init__(scan_id, target_url, config_override)
        self.visited_urls: Set[str] = set()
        self.to_visit: List[tuple] = []  # (url, depth, parent_url)
        self.crawled_pages: List[CrawledPage] = []
        self.browser: Optional[Browser] = None
        self.context: Optional[BrowserContext] = None
        self.page: Optional[Page] = None
        self.semaphore: Optional[asyncio.Semaphore] = None

    @property
    def module_name(self) -> str:
        return "crawler"

    async def run(self):
        self.logger.info(f"Iniciando crawler en: {self.target_url}")

        if not self._is_enabled("quality.crawler"):
            self.logger.info("Crawler deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        config = self._get_config("quality.crawler")

        try:
            # Configurar semáforo para concurrencia
            max_concurrent = config.get("max_concurrent", 5) if isinstance(config, dict) else 5
            self.semaphore = asyncio.Semaphore(max_concurrent)

            # Inicializar Playwright
            await self._init_browser()

            # Normalizar URL inicial
            start_url = normalize_url(self.target_url)
            self.to_visit.append((start_url, 0, None))

            # Crawl principal
            await self._crawl(config)

            # Guardar páginas en BD
            self._save_pages()

            self.result.metadata = {
                "pages_crawled": len(self.crawled_pages),
                "max_depth_reached": max((p.depth for p in self.crawled_pages), default=0),
                "total_links_found": sum(len(p.links) for p in self.crawled_pages),
                "total_forms_found": sum(len(p.forms) for p in self.crawled_pages),
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Crawler completado: {len(self.crawled_pages)} páginas rastreadas")

        except Exception as e:
            self.logger.error(f"Error en crawler: {e}")
            self.result.mark_completed(success=False, error=str(e))
        finally:
            await self._close_browser()

        return self.result

    async def _init_browser(self):
        """Inicializa navegador Playwright."""
        playwright = await async_playwright().start()
        self.browser = await playwright.chromium.launch(
            headless=True,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--disable-dev-shm-usage",
                "--no-sandbox",
                "--disable-setuid-sandbox",
            ]
        )
        self.context = await self.browser.new_context(
            user_agent=self.config.app.user_agent,
            viewport={"width": 1280, "height": 720},
            ignore_https_errors=True,
        )
        self.page = await self.context.new_page()

        # Configurar timeouts
        timeout = self._get_config("quality.crawler.timeout_seconds", 30) * 1000
        self.page.set_default_timeout(timeout)
        self.page.set_default_navigation_timeout(timeout)

    async def _close_browser(self):
        """Cierra navegador."""
        if self.context:
            await self.context.close()
        if self.browser:
            await self.browser.close()

    async def _crawl(self, config) -> None:
        """Ejecuta el crawling recursivo."""
        max_depth = self._get_config("quality.crawler.max_depth", 3)
        max_pages = self._get_config("quality.crawler.max_pages", 500)
        respect_robots = self._get_config("quality.crawler.respect_robots_txt", True)
        excluded_patterns = self._get_config("quality.crawler.excluded_patterns", [])

        # Robots.txt (simplificado - en producción usar robotparser)
        robots_rules = {}
        if respect_robots:
            robots_rules = await self._fetch_robots_txt()

        # Procesar cola de URLs
        while self.to_visit and len(self.crawled_pages) < max_pages:
            # Tomar batch de URLs para procesar en paralelo
            batch_size = min(5, len(self.to_visit), max_pages - len(self.crawled_pages))
            batch = []

            for _ in range(batch_size):
                if not self.to_visit:
                    break
                url, depth, parent = self.to_visit.pop(0)

                # Verificar si ya visitado
                normalized = normalize_url(url)
                if normalized in self.visited_urls:
                    continue

                # Verificar profundidad
                if depth > max_depth:
                    continue

                # Verificar patrones excluidos
                if any(re.search(p, normalized) for p in excluded_patterns):
                    continue

                # Verificar robots.txt
                if not self._allowed_by_robots(normalized, robots_rules):
                    continue

                # Verificar mismo dominio
                if not is_same_domain(normalized, self.target_url):
                    continue

                self.visited_urls.add(normalized)
                batch.append((normalized, depth, parent))

            if not batch:
                break

            # Procesar batch en paralelo
            tasks = [self._crawl_page(url, depth, parent) for url, depth, parent in batch]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    self.logger.warning(f"Error crawl {batch[i][0]}: {result}")
                elif result:
                    self.crawled_pages.append(result)
                    # Agregar nuevos enlaces a la cola
                    for link in result.links:
                        link_norm = normalize_url(link)
                        if link_norm not in self.visited_urls:
                            self.to_visit.append((link_norm, depth + 1, result.url))

    async def _crawl_page(self, url: str, depth: int, parent_url: Optional[str]) -> Optional[CrawledPage]:
        """Rastrea una página individual."""
        async with self.semaphore:
            try:
                start_time = datetime.now()

                # Navegar a la página
                response = await self.page.goto(url, wait_until="domcontentloaded")

                # Esperar a que la red esté inactiva si está configurado
                if self._get_config("quality.crawler.wait_for_network_idle", True):
                    try:
                        await self.page.wait_for_load_state("networkidle", timeout=5000)
                    except Exception:
                        pass  # Timeout, continuar

                load_time = int((datetime.now() - start_time).total_seconds() * 1000)

                if not response:
                    self.logger.warning(f"No response for {url}")
                    return None

                status_code = response.status
                content_type = response.headers.get("content-type", "")

                # Solo procesar HTML
                if "text/html" not in content_type:
                    return None

                # Obtener contenido
                html = await self.page.content()

                # Extraer datos
                title = await self.page.title()
                links = await self._extract_links(url)
                forms = await self._extract_forms()
                scripts = await self._extract_scripts()
                images = await self._extract_images()

                # Headers y cookies
                headers = dict(response.headers)
                cookies = await self._get_cookies()

                return CrawledPage(
                    url=url,
                    title=title,
                    status_code=status_code,
                    content_type=content_type,
                    content_length=len(html.encode()),
                    load_time_ms=load_time,
                    depth=depth,
                    parent_url=parent_url,
                    headers=headers,
                    cookies=cookies,
                    html=html,
                    links=links,
                    forms=forms,
                    scripts=scripts,
                    images=images,
                )

            except Exception as e:
                self.logger.debug(f"Error crawling {url}: {e}")
                return None

    async def _extract_links(self, base_url: str) -> List[str]:
        """Extrae todos los enlaces de la página."""
        links = []

        # Enlaces <a>
        anchors = await self.page.query_selector_all("a[href]")
        for a in anchors:
            href = await a.get_attribute("href")
            if href:
                absolute = urljoin(base_url, href)
                absolute, _ = urldefrag(absolute)  # Remover fragment
                if validate_url(absolute) and is_same_domain(absolute, self.target_url):
                    links.append(absolute)

        return list(set(links))

    async def _extract_forms(self) -> List[Dict]:
        """Extrae formularios de la página."""
        forms = []
        form_elements = await self.page.query_selector_all("form")

        for form in form_elements:
            form_data = {
                "action": await form.get_attribute("action") or "",
                "method": (await form.get_attribute("method") or "GET").upper(),
                "enctype": await form.get_attribute("enctype") or "application/x-www-form-urlencoded",
                "fields": [],
            }

            # Inputs, selects, textareas
            inputs = await form.query_selector_all("input, select, textarea")
            for inp in inputs:
                tag = await inp.evaluate("el => el.tagName.toLowerCase()")
                field = {
                    "tag": tag,
                    "name": await inp.get_attribute("name") or "",
                    "type": await inp.get_attribute("type") or ("text" if tag == "input" else tag),
                    "required": await inp.get_attribute("required") is not None,
                    "value": await inp.get_attribute("value") or "",
                    "placeholder": await inp.get_attribute("placeholder") or "",
                }
                form_data["fields"].append(field)

            forms.append(form_data)

        return forms

    async def _extract_scripts(self) -> List[str]:
        """Extrae scripts de la página."""
        scripts = []
        script_elements = await self.page.query_selector_all("script[src]")
        for s in script_elements:
            src = await s.get_attribute("src")
            if src:
                scripts.append(src)
        return scripts

    async def _extract_images(self) -> List[str]:
        """Extrae imágenes de la página."""
        images = []
        img_elements = await self.page.query_selector_all("img[src]")
        for img in img_elements:
            src = await img.get_attribute("src")
            if src:
                images.append(src)
        return images

    async def _get_cookies(self) -> Dict[str, str]:
        """Obtiene cookies de la página."""
        cookies = await self.context.cookies()
        return {c["name"]: c["value"] for c in cookies}

    async def _fetch_robots_txt(self) -> Dict[str, List[str]]:
        """Obtiene y parsea robots.txt (simplificado)."""
        try:
            parsed = urlparse(self.target_url)
            robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
            response = await self.page.goto(robots_url)
            if response and response.status == 200:
                content = await self.page.content()
                # Parseo básico
                return self._parse_robots_txt(content)
        except Exception:
            pass
        return {}

    def _parse_robots_txt(self, content: str) -> Dict[str, List[str]]:
        """Parsea robots.txt básico."""
        rules = {"disallow": [], "allow": []}
        current_agent = None

        for line in content.split("\n"):
            line = line.strip()
            if line.startswith("User-agent:"):
                current_agent = line.split(":", 1)[1].strip()
            elif line.startswith("Disallow:") and (current_agent == "*" or current_agent is None):
                path = line.split(":", 1)[1].strip()
                if path:
                    rules["disallow"].append(path)
            elif line.startswith("Allow:") and (current_agent == "*" or current_agent is None):
                path = line.split(":", 1)[1].strip()
                if path:
                    rules["allow"].append(path)

        return rules

    def _allowed_by_robots(self, url: str, robots_rules: Dict) -> bool:
        """Verifica si URL está permitida por robots.txt."""
        parsed = urlparse(url)
        path = parsed.path or "/"

        for disallow in robots_rules.get("disallow", []):
            if path.startswith(disallow):
                # Verificar si hay allow que lo sobreescribe
                allowed = False
                for allow in robots_rules.get("allow", []):
                    if path.startswith(allow) and len(allow) > len(disallow):
                        allowed = True
                        break
                if not allowed:
                    return False
        return True

    def _save_pages(self) -> None:
        """Guarda páginas rastreadas en base de datos."""
        import json
        for page in self.crawled_pages:
            db_page = DBPage(
                scan_id=self.scan_id,
                url=page.url,
                title=page.title,
                status_code=page.status_code,
                content_type=page.content_type,
                content_length=page.content_length,
                load_time_ms=page.load_time_ms,
                depth=page.depth,
                parent_url=page.parent_url,
                headers=json.dumps(page.headers),
                cookies=json.dumps(page.cookies),
            )
            self.add_page(db_page)

        # También agregar hallazgos de rendimiento
        slow_pages = [p for p in self.crawled_pages if p.load_time_ms > 5000]
        for page in slow_pages:
            self.add_finding(
                category="slow_page",
                title=f"Página lenta: {page.url}",
                description=f"Tiempo de carga: {page.load_time_ms}ms (umbral: 5000ms)",
                severity=FindingSeverity.LOW,
                evidence={"url": page.url, "load_time_ms": page.load_time_ms},
                recommendation="Optimizar tiempo de carga del servidor/frontend. Revisar consultas DB, assets, caché.",
            )

        # Páginas con errores 4xx/5xx
        error_pages = [p for p in self.crawled_pages if p.status_code >= 400]
        for page in error_pages:
            severity = FindingSeverity.HIGH if page.status_code >= 500 else FindingSeverity.MEDIUM
            self.add_finding(
                category="http_error",
                title=f"Error HTTP {page.status_code}: {page.url}",
                description=f"La página retorna código {page.status_code}",
                severity=severity,
                evidence={"url": page.url, "status_code": page.status_code},
                recommendation="Corregir error del servidor. Verificar logs y rutas.",
            )

        # Imágenes rotas (detectar por src que fallan - requeriría requests adicionales)
        # Se deja para link_checker module