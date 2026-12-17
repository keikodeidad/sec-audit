"""Módulo de Scraper masivo para CyberAudit Pro."""

import asyncio
import json
import csv
import re
from typing import List, Dict, Any, Optional, Callable, Union
from datetime import datetime
from dataclasses import dataclass, field, asdict
from pathlib import Path
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

from playwright.async_api import Page, ElementHandle, Locator

from cyberaudit.core.base import IntelligenceModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity, Technology
from cyberaudit.utils import normalize_url, sanitize_filename


@dataclass
class ScrapedItem:
    """Item de datos extraído."""
    url: str
    selector: str
    data: Dict[str, Any]
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class ScraperConfig:
    """Configuración del scraper para un sitio."""
    name: str
    start_urls: List[str]
    # Selectores
    item_selector: str  # Selector para cada item en la lista
    fields: Dict[str, str]  # field_name -> CSS selector (relativo al item)
    # Paginación
    pagination: Optional[Dict] = None  # Config de paginación
    # Navegación
    click_to_load: Optional[str] = None  # Selector para "Load more" button
    scroll_to_load: bool = False
    max_scroll_attempts: int = 10
    # Filtros
    list_container_selector: Optional[str] = None
    # Post-procesamiento
    transformers: Dict[str, Callable] = field(default_factory=dict)
    # Rate limiting
    delay_ms: int = 1000
    # Detalles (opcional)
    detail_url_field: Optional[str] = None  # Campo que contiene URL de detalle
    detail_fields: Dict[str, str] = field(default_factory=dict)


class ScraperModule(IntelligenceModule):
    """Extractor masivo de datos estructurados con soporte para paginación."""

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        super().__init__(scan_id, target_url, config_override)
        self.scraped_data: List[ScrapedItem] = []
        self.page: Optional[Page] = None
        self.config_obj: Optional[ScraperConfig] = None

    @property
    def module_name(self) -> str:
        return "scraper"

    async def run(self):
        self.logger.info(f"Iniciando Scraper en: {self.target_url}")

        if not self._is_enabled("intelligence.scraper"):
            self.logger.info("Scraper deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        config = self._get_config("intelligence.scraper")

        try:
            # Cargar configuración del scraper
            self.config_obj = await self._load_scraper_config(config)

            # Inicializar navegador
            await self._init_browser()

            # Ejecutar scraping
            await self._scrape()

            # Guardar resultados
            await self._save_results()

            self.result.metadata = {
                "items_scraped": len(self.scraped_data),
                "start_urls": self.config_obj.start_urls,
                "fields": list(self.config_obj.fields.keys()),
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Scraper completado: {len(self.scraped_data)} items extraídos")

        except Exception as e:
            self.logger.error(f"Error en Scraper: {e}")
            self.result.mark_completed(success=False, error=str(e))
        finally:
            await self._close_browser()

        return self.result

    async def _load_scraper_config(self, config) -> ScraperConfig:
        """Carga configuración del scraper desde archivo o usa target_url como start_url."""
        # Buscar archivo de configuración específico
        signatures_dir = Path("data/signatures")
        config_files = list(signatures_dir.glob("scraper_*.yaml")) + list(signatures_dir.glob("scraper_*.json"))

        if config_files:
            # Usar el primero encontrado
            import yaml
            with open(config_files[0], "r", encoding="utf-8") as f:
                if config_files[0].suffix == ".yaml":
                    data = yaml.safe_load(f)
                else:
                    data = json.load(f)
                return ScraperConfig(**data)

        # Configuración por defecto: extraer enlaces y títulos genéricos
        return ScraperConfig(
            name="generic",
            start_urls=[self.target_url],
            item_selector="a[href]",
            fields={
                "url": "@href",
                "title": "text",
            },
            pagination={
                "type": "next_link",
                "selector": "a.next, a[rel='next'], .pagination a:last-child, button:has-text('Next')",
            },
        )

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

    async def _scrape(self):
        """Ejecuta el scraping principal."""
        if not self.config_obj:
            return

        max_items = self._get_config("intelligence.scraper.max_items_per_page", 100)

        for start_url in self.config_obj.start_urls:
            self.logger.info(f"Scraping: {start_url}")
            await self._scrape_url(start_url, max_items)

    async def _scrape_url(self, url: str, max_items: int):
        """Scrape una URL con paginación."""
        try:
            await self.page.goto(url, wait_until="networkidle", timeout=30000)
            await self.page.wait_for_timeout(self.config_obj.delay_ms)

            page_count = 0
            while len(self.scraped_data) < max_items:
                page_count += 1
                self.logger.info(f"  Página {page_count}, items: {len(self.scraped_data)}")

                # Extraer items de la página actual
                items = await self._extract_items()
                for item in items:
                    if len(self.scraped_data) >= max_items:
                        break
                    self.scraped_data.append(item)

                # Si no hay más items, terminar
                if not items:
                    break

                # Manejar paginación
                has_next = await self._go_to_next_page()
                if not has_next:
                    break

                await self.page.wait_for_timeout(self.config_obj.delay_ms)

        except Exception as e:
            self.logger.error(f"Error scraping {url}: {e}")

    async def _extract_items(self) -> List[ScrapedItem]:
        """Extrae items de la página actual."""
        items = []

        if not self.config_obj or not self.page:
            return items

        try:
            # Esperar a que existan los elementos
            await self.page.wait_for_selector(self.config_obj.item_selector, timeout=5000)

            # Obtener todos los elementos item
            elements = await self.page.query_selector_all(self.config_obj.item_selector)

            for el in elements:
                if len(self.scraped_data) >= self._get_config("intelligence.scraper.max_items_per_page", 100):
                    break

                item_data = await self._extract_item_data(el)
                if item_data:
                    items.append(ScrapedItem(
                        url=self.page.url,
                        selector=self.config_obj.item_selector,
                        data=item_data,
                    ))

        except Exception as e:
            self.logger.debug(f"Error extrayendo items: {e}")

        return items

    async def _extract_item_data(self, element: ElementHandle) -> Optional[Dict[str, Any]]:
        """Extrae datos de un elemento item según los campos configurados."""
        data = {}

        for field_name, selector in self.config_obj.fields.items():
            try:
                value = await self._extract_field(element, selector)
                if value is not None:
                    # Aplicar transformer si existe
                    if field_name in self.config_obj.transformers:
                        value = self.config_obj.transformers[field_name](value)
                    data[field_name] = value
            except Exception as e:
                self.logger.debug(f"Error extrayendo campo {field_name}: {e}")

        return data if data else None

    async def _extract_field(self, element: ElementHandle, selector: str) -> Any:
        """Extrae un campo usando selector CSS o atributo especial."""
        # Selectores especiales
        if selector.startswith("@"):
            # Atributo: @href, @src, @alt, etc.
            attr = selector[1:]
            return await element.get_attribute(attr)

        if selector == "text":
            return (await element.text_content() or "").strip()

        if selector == "html":
            return await element.evaluate("el => el.innerHTML")

        # Selector CSS normal (buscar dentro del elemento)
        try:
            child = await element.query_selector(selector)
            if child:
                return (await child.text_content() or "").strip()
        except Exception:
            pass

        return None

    async def _go_to_next_page(self) -> bool:
        """Navega a la siguiente página según configuración de paginación."""
        if not self.config_obj or not self.config_obj.pagination or not self.page:
            return False

        pag = self.config_obj.pagination
        pag_type = pag.get("type", "next_link")

        try:
            if pag_type == "next_link":
                # Buscar enlace "Next" o similar
                selector = pag.get("selector", "a.next, a[rel='next'], .pagination a:last-child, button:has-text('Next')")
                next_link = await self.page.query_selector(selector)
                if next_link:
                    # Verificar que no sea el mismo enlace (evitar bucles)
                    href = await next_link.get_attribute("href")
                    if href and href != self.page.url:
                        await next_link.click()
                        await self.page.wait_for_load_state("networkidle")
                        return True

            elif pag_type == "page_param":
                # Paginación por parámetro URL (?page=2, ?p=2, etc.)
                param = pag.get("param", "page")
                current_page = pag.get("current_page", 1)
                max_pages = pag.get("max_pages", 100)

                if current_page < max_pages:
                    current_page += 1
                    pag["current_page"] = current_page
                    new_url = self._add_url_param(self.page.url, param, str(current_page))
                    await self.page.goto(new_url, wait_until="networkidle")
                    return True

            elif pag_type == "click_load_more":
                # Botón "Load more" / "Ver más"
                selector = pag.get("selector", "button:has-text('Load more'), button:has-text('Ver más'), .load-more")
                btn = await self.page.query_selector(selector)
                if btn:
                    await btn.click()
                    await self.page.wait_for_timeout(2000)
                    return True

            elif pag_type == "infinite_scroll":
                # Scroll infinito
                max_attempts = self.config_obj.max_scroll_attempts
                prev_height = 0

                for _ in range(max_attempts):
                    await self.page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                    await self.page.wait_for_timeout(1000)
                    height = await self.page.evaluate("document.body.scrollHeight")
                    if height == prev_height:
                        break
                    prev_height = height
                return True

        except Exception as e:
            self.logger.debug(f"Error en paginación: {e}")

        return False

    def _add_url_param(self, url: str, param: str, value: str) -> str:
        """Agrega o actualiza parámetro en URL."""
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        query[param] = [value]
        new_query = urlencode(query, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    async def _save_results(self):
        """Guarda resultados en archivos y BD."""
        if not self.scraped_data:
            return

        # 1. Guardar como JSON
        await self._save_json()

        # 2. Guardar como CSV
        await self._save_csv()

        # 3. Guardar en BD como hallazgos de inteligencia
        self._save_to_db()

    async def _save_json(self):
        """Guarda datos en JSON."""
        output_dir = Path(self._get_config("reports.output_dir", "reports/output"))
        output_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = output_dir / f"scraped_{self.scan_id}_{timestamp}.json"

        data = [asdict(item) for item in self.scraped_data]
        # Convertir datetime a string
        for d in data:
            d["timestamp"] = d["timestamp"].isoformat()

        with open(filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        self.logger.info(f"Datos guardados en JSON: {filename}")

    async def _save_csv(self):
        """Guarda datos en CSV."""
        output_dir = Path(self._get_config("reports.output_dir", "reports/output"))
        output_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = output_dir / f"scraped_{self.scan_id}_{timestamp}.csv"

        if not self.scraped_data:
            return

        # Obtener todas las claves posibles
        all_keys = set()
        for item in self.scraped_data:
            all_keys.update(item.data.keys())

        fieldnames = ["url", "selector", "timestamp"] + sorted(all_keys)

        with open(filename, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for item in self.scraped_data:
                row = {
                    "url": item.url,
                    "selector": item.selector,
                    "timestamp": item.timestamp.isoformat(),
                }
                row.update(item.data)
                writer.writerow(row)

        self.logger.info(f"Datos guardados en CSV: {filename}")

    def _save_to_db(self):
        """Guarda resumen en BD como hallazgos."""
        # Contar por tipo de dato
        if not self.scraped_data:
            return

        self.add_finding(
            category="data_extracted",
            title=f"Datos extraídos: {len(self.scraped_data)} items",
            description=f"Se extrajeron {len(self.scraped_data)} items usando scraper '{self.config_obj.name}'",
            severity=FindingSeverity.INFO,
            evidence={
                "items_count": len(self.scraped_data),
                "fields": list(self.config_obj.fields.keys()),
                "start_urls": self.config_obj.start_urls,
            },
            recommendation="Revisar datos extraídos en archivos JSON/CSV generados.",
        )

    async def _close_browser(self):
        """Cierra navegador."""
        if hasattr(self, '_context') and self._context:
            await self._context.close()
        if hasattr(self, '_browser') and self._browser:
            await self._browser.close()
        if hasattr(self, '_playwright') and self._playwright:
            await self._playwright.stop()