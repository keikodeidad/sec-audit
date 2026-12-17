"""Módulo de Link Checker para CyberAudit Pro."""

import asyncio
import aiohttp
from typing import List, Dict, Any, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urldefrag
from datetime import datetime
from dataclasses import dataclass

from cyberaudit.core.base import QualityModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity
from cyberaudit.utils import normalize_url, is_same_domain, is_static_resource, validate_url


@dataclass
class LinkResult:
    """Resultado de verificación de un enlace."""
    url: str
    source_url: str  # Página donde se encontró el enlace
    link_text: str
    status_code: Optional[int] = None
    is_broken: bool = False
    is_redirect: bool = False
    redirect_chain: List[str] = None
    final_url: Optional[str] = None
    response_time_ms: int = 0
    error: Optional[str] = None
    content_type: Optional[str] = None

    def __post_init__(self):
        if self.redirect_chain is None:
            self.redirect_chain = []


class LinkCheckerModule(QualityModule):
    """Verificador de enlaces rotos y redirecciones problemáticas."""

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        super().__init__(scan_id, target_url, config_override)
        self.checked_urls: Dict[str, LinkResult] = {}  # Cache de URLs ya verificadas
        self.session: Optional[aiohttp.ClientSession] = None

    @property
    def module_name(self) -> str:
        return "link_checker"

    async def run(self):
        self.logger.info(f"Iniciando Link Checker en: {self.target_url}")

        if not self._is_enabled("quality.link_checker"):
            self.logger.info("Link Checker deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        config = self._get_config("quality.link_checker")

        try:
            # Obtener páginas ya rastreadas (del crawler) o descubrir enlaces
            urls_to_check = await self._discover_links(config)

            # Verificar enlaces
            await self._check_links(urls_to_check, config)

            # Procesar resultados y crear hallazgos
            self._process_results()

            self.result.metadata = {
                "total_links": len(self.checked_urls),
                "broken_links": sum(1 for r in self.checked_urls.values() if r.is_broken),
                "redirects": sum(1 for r in self.checked_urls.values() if r.is_redirect),
                "external_links": sum(1 for r in self.checked_urls.values() if not is_same_domain(r.url, self.target_url)),
                "avg_response_time_ms": self._avg_response_time(),
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Link Checker completado: {len(self.checked_urls)} enlaces verificados")

        except Exception as e:
            self.logger.error(f"Error en Link Checker: {e}")
            self.result.mark_completed(success=False, error=str(e))
        finally:
            await self._close_session()

        return self.result

    async def _discover_links(self, config) -> List[Tuple[str, str, str]]:
        """
        Descubre enlaces a verificar.
        Retorna lista de (url, source_url, link_text).
        """
        urls = []

        # 1. Intentar obtener páginas del crawler (desde BD)
        from cyberaudit.db.database import get_database
        db = get_database()
        pages = db.get_pages(self.scan_id)

        if pages:
            self.logger.info(f"Obteniendo enlaces de {len(pages)} páginas rastreadas")
            for page in pages:
                # Re-rastrear la página para extraer enlaces (simplificado)
                # En implementación completa, los enlaces se guardarían en BD durante el crawl
                page_links = await self._extract_links_from_page(page.url)
                for link_url, link_text in page_links:
                    urls.append((link_url, page.url, link_text))
        else:
            # 2. Fallback: extraer enlaces de la página principal
            self.logger.info("No hay páginas rastreadas, extrayendo enlaces de página principal")
            main_links = await self._extract_links_from_page(self.target_url)
            urls.extend([(u, self.target_url, t) for u, t in main_links])

        # Deduplicar
        seen = set()
        unique_urls = []
        for url, source, text in urls:
            norm = normalize_url(url)
            if norm not in seen:
                seen.add(norm)
                unique_urls.append((norm, source, text))

        return unique_urls

    async def _extract_links_from_page(self, url: str) -> List[Tuple[str, str]]:
        """Extrae enlaces de una página usando aiohttp + BeautifulSoup."""
        from bs4 import BeautifulSoup

        try:
            if not self.session:
                timeout = aiohttp.ClientTimeout(total=10)
                self.session = aiohttp.ClientSession(
                    timeout=timeout,
                    headers={"User-Agent": self.config.app.user_agent}
                )

            async with self.session.get(url) as response:
                if response.status != 200:
                    return []

                content_type = response.headers.get("Content-Type", "")
                if "text/html" not in content_type:
                    return []

                html = await response.text()
                soup = BeautifulSoup(html, "html.parser")

                links = []
                for a in soup.find_all("a", href=True):
                    href = a["href"]
                    text = a.get_text(strip=True)[:100]  # Limitar texto
                    absolute = urljoin(url, href)
                    absolute, _ = urldefrag(absolute)

                    if validate_url(absolute):
                        links.append((absolute, text or "(sin texto)"))

                return links

        except Exception as e:
            self.logger.debug(f"Error extrayendo enlaces de {url}: {e}")
            return []

    async def _check_links(self, urls: List[Tuple[str, str, str]], config) -> None:
        """Verifica una lista de enlaces."""
        check_internal = self._get_config("quality.link_checker.check_internal_links", True)
        check_external = self._get_config("quality.link_checker.check_external_links", True)
        follow_redirects = self._get_config("quality.link_checker.follow_redirects", True)
        max_redirects = self._get_config("quality.link_checker.max_redirects", 5)
        timeout = self._get_config("quality.link_checker.timeout_seconds", 10)
        broken_codes = set(self._get_config("quality.link_checker.status_codes_broken", [404, 500, 502, 503, 504]))

        if not self.session:
            timeout_obj = aiohttp.ClientTimeout(total=timeout)
            self.session = aiohttp.ClientSession(
                timeout=timeout_obj,
                headers={"User-Agent": self.config.app.user_agent}
            )

        # Filtrar según configuración
        filtered_urls = []
        for url, source, text in urls:
            is_internal = is_same_domain(url, self.target_url)
            if is_internal and not check_internal:
                continue
            if not is_internal and not check_external:
                continue

            # Saltar recursos estáticos para verificación rápida (opcional)
            if is_static_resource(url):
                # Solo HEAD request para estáticos
                pass

            filtered_urls.append((url, source, text, is_internal))

        self.logger.info(f"Verificando {len(filtered_urls)} enlaces ({sum(1 for _,_,_,i in filtered_urls if i)} internos)")

        # Procesar en batches para controlar concurrencia
        semaphore = asyncio.Semaphore(10)  # Max 10 concurrentes

        async def check_with_semaphore(url, source, text, is_internal):
            async with semaphore:
                return await self._check_single_link(url, source, text, is_internal, follow_redirects, max_redirects, broken_codes)

        tasks = [check_with_semaphore(u, s, t, i) for u, s, t, i in filtered_urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                self.logger.debug(f"Error checking {filtered_urls[i][0]}: {result}")
            elif result:
                self.checked_urls[result.url] = result

    async def _check_single_link(
        self,
        url: str,
        source_url: str,
        link_text: str,
        is_internal: bool,
        follow_redirects: bool,
        max_redirects: int,
        broken_codes: Set[int]
    ) -> LinkResult:
        """Verifica un enlace individual."""
        result = LinkResult(
            url=url,
            source_url=source_url,
            link_text=link_text,
        )

        start_time = datetime.now()

        try:
            # Usar HEAD para rapidez, fallback a GET si no permitido
            try:
                async with self.session.head(url, allow_redirects=follow_redirects, max_redirects=max_redirects) as response:
                    result.status_code = response.status
                    result.content_type = response.headers.get("Content-Type")
                    result.final_url = str(response.url)
                    result.is_redirect = len(response.history) > 0
                    result.redirect_chain = [str(r.url) for r in response.history]

                    # Verificar si está roto
                    if response.status in broken_codes:
                        result.is_broken = True

            except aiohttp.ClientResponseError as e:
                # HEAD no permitido, probar GET
                async with self.session.get(url, allow_redirects=follow_redirects, max_redirects=max_redirects) as response:
                    result.status_code = response.status
                    result.content_type = response.headers.get("Content-Type")
                    result.final_url = str(response.url)
                    result.is_redirect = len(response.history) > 0
                    result.redirect_chain = [str(r.url) for r in response.history]

                    if response.status in broken_codes:
                        result.is_broken = True

            except asyncio.TimeoutError:
                result.error = "Timeout"
                result.is_broken = True

        except aiohttp.ClientConnectorError as e:
            result.error = f"Connection error: {str(e)}"
            result.is_broken = True
        except aiohttp.ClientError as e:
            result.error = f"Client error: {str(e)}"
            result.is_broken = True
        except Exception as e:
            result.error = f"Error: {str(e)}"
            result.is_broken = True

        result.response_time_ms = int((datetime.now() - start_time).total_seconds() * 1000)
        return result

    def _process_results(self):
        """Procesa resultados y crea hallazgos."""
        broken_links = [r for r in self.checked_urls.values() if r.is_broken]
        redirect_links = [r for r in self.checked_urls.values() if r.is_redirect and len(r.redirect_chain) > 3]
        slow_links = [r for r in self.checked_urls.values() if r.response_time_ms > 5000 and not r.is_broken]

        # Enlaces rotos
        for link in broken_links:
            severity = FindingSeverity.HIGH if link.status_code and link.status_code >= 500 else FindingSeverity.MEDIUM
            self.add_finding(
                category="broken_link",
                title=f"Enlace roto: {link.link_text[:50]} ({link.url[:80]})",
                description=f"Enlace en {link.source_url} retorna HTTP {link.status_code or 'N/A'}: {link.error or 'Error desconocido'}",
                severity=severity,
                evidence={
                    "url": link.url,
                    "source_url": link.source_url,
                    "link_text": link.link_text,
                    "status_code": link.status_code,
                    "error": link.error,
                    "redirect_chain": link.redirect_chain,
                },
                recommendation="Corregir o eliminar el enlace roto. Verificar que la URL destino sea correcta y accesible.",
            )

        # Redirecciones excesivas
        for link in redirect_links:
            self.add_finding(
                category="excessive_redirects",
                title=f"Redirecciones excesivas: {link.url[:80]}",
                description=f"El enlace redirecciona {len(link.redirect_chain)} veces antes de llegar a destino final",
                severity=FindingSeverity.LOW,
                evidence={
                    "url": link.url,
                    "redirect_count": len(link.redirect_chain),
                    "redirect_chain": link.redirect_chain,
                    "final_url": link.final_url,
                },
                recommendation="Actualizar enlace para apuntar directamente a la URL final. Reducir cadena de redirecciones.",
            )

        # Enlaces lentos
        for link in slow_links:
            self.add_finding(
                category="slow_link",
                title=f"Enlace lento: {link.link_text[:50]} ({link.response_time_ms}ms)",
                description=f"Enlace en {link.source_url} tarda {link.response_time_ms}ms en responder",
                severity=FindingSeverity.LOW,
                evidence={
                    "url": link.url,
                    "source_url": link.source_url,
                    "response_time_ms": link.response_time_ms,
                },
                recommendation="Optimizar rendimiento del recurso destino. Considerar CDN, compresión, o caché.",
            )

        # Estadísticas de enlaces externos
        external_links = [r for r in self.checked_urls.values() if not is_same_domain(r.url, self.target_url)]
        if external_links:
            self.add_finding(
                category="external_links_summary",
                title=f"{len(external_links)} enlaces externos detectados",
                description=f"Se encontraron {len(external_links)} enlaces a dominios externos",
                severity=FindingSeverity.INFO,
                evidence={
                    "count": len(external_links),
                    "domains": list(set(urlparse(r.url).netloc for r in external_links))[:20],
                },
                recommendation="Revisar enlaces externos periódicamente. Considerar atributo rel='noopener noreferrer' para seguridad.",
            )

    def _avg_response_time(self) -> float:
        """Calcula tiempo de respuesta promedio."""
        times = [r.response_time_ms for r in self.checked_urls.values() if r.response_time_ms > 0]
        return sum(times) / len(times) if times else 0

    async def _close_session(self):
        """Cierra sesión HTTP."""
        if self.session:
            await self.session.close()
            self.session = None