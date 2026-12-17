"""Módulo de Technology Detector para CyberAudit Pro."""

import asyncio
import re
import json
from typing import List, Dict, Any, Optional, Set
from datetime import datetime
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from playwright.async_api import Page, Response

from cyberaudit.core.base import IntelligenceModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity, Technology
from cyberaudit.utils import normalize_url


@dataclass
class TechSignature:
    """Firma de tecnología para detección."""
    name: str
    category: str  # framework, cms, server, cdn, analytics, javascript, etc.
    # Métodos de detección
    headers: Dict[str, str] = field(default_factory=dict)  # header -> regex pattern
    html_patterns: List[str] = field(default_factory=list)  # regex patterns en HTML
    script_patterns: List[str] = field(default_factory=list)  # regex patterns en URLs de scripts
    meta_patterns: Dict[str, str] = field(default_factory=dict)  # meta name -> regex
    cookies_patterns: Dict[str, str] = field(default_factory=dict)  # cookie name -> regex
    js_vars: List[str] = field(default_factory=list)  # variables globales JS
    confidence: float = 1.0
    version_extractors: List[str] = field(default_factory=list)  # regex para extraer versión
    implies: List[str] = field(default_factory=list)  # otras tecnologías implicadas
    excludes: List[str] = field(default_factory=list)  # tecnologías que excluye


class TechDetectorModule(IntelligenceModule):
    """Detector de tecnologías web (frameworks, CMS, servidores, CDNs, analytics, etc.)."""

    def __init__(self, scan_id: int, target_url: str, config_override: Dict[str, Any] | None = None):
        super().__init__(scan_id, target_url, config_override)
        self.signatures: List[TechSignature] = []
        self.detected_techs: Dict[str, Technology] = {}  # name -> Technology
        self.page: Optional[Page] = None
        self.response_data: Dict[str, Any] = {}

    @property
    def module_name(self) -> str:
        return "tech_detector"

    async def run(self):
        self.logger.info(f"Iniciando Tech Detector en: {self.target_url}")

        if not self._is_enabled("intelligence.tech_detector"):
            self.logger.info("Tech Detector deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        config = self._get_config("intelligence.tech_detector")

        try:
            # Cargar firmas
            await self._load_signatures()

            # Intentar inicializar navegador (con fallback a HTTP)
            browser_ok = await self._init_browser()

            if browser_ok:
                # Obtener datos con Playwright
                await self._fetch_page_data_playwright()
            else:
                # Fallback: obtener datos con aiohttp
                await self._fetch_page_data_http()

            # Detectar tecnologías (funciona con ambos métodos)
            await self._detect_technologies()

            # Guardar en BD
            self._save_technologies()

            self.result.metadata = {
                "technologies_detected": len(self.detected_techs),
                "categories": list(set(t.category for t in self.detected_techs.values())),
                "method": "playwright" if browser_ok else "http",
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Tech Detector completado: {len(self.detected_techs)} tecnologías detectadas")

        except Exception as e:
            self.logger.error(f"Error en Tech Detector: {e}")
            self.result.mark_completed(success=False, error=str(e))
        finally:
            await self._close_browser()

        return self.result

    async def _load_signatures(self):
        """Carga firmas de tecnologías desde archivo YAML o usa built-in."""
        signatures_file = self._get_config("intelligence.tech_detector.custom_signatures_file", "data/tech_signatures.yaml")

        # Firmas built-in (subset de Wappalyzer)
        self.signatures = self._get_builtin_signatures()

        # Cargar firmas personalizadas si existe el archivo
        try:
            import yaml
            path = Path(signatures_file)
            if path.exists():
                with open(path, "r", encoding="utf-8") as f:
                    custom = yaml.safe_load(f)
                    if custom and "technologies" in custom:
                        for tech_data in custom["technologies"]:
                            self.signatures.append(TechSignature(**tech_data))
                self.logger.info(f"Cargadas {len(custom.get('technologies', []))} firmas personalizadas")
        except Exception as e:
            self.logger.debug(f"No se pudieron cargar firmas personalizadas: {e}")

    def _get_builtin_signatures(self) -> List[TechSignature]:
        """Retorna firmas built-in de tecnologías comunes."""
        return [
            # === FRAMEWORKS FRONTEND ===
            TechSignature(
                name="React",
                category="framework",
                headers={},
                html_patterns=[r'data-reactroot', r'data-react-id', r'react\.development\.js', r'react\.production\.min\.js'],
                script_patterns=[r'react\.development\.js', r'react\.production\.min\.js', r'react-dom'],
                js_vars=["React", "ReactDOM", "__REACT_DEVTOOLS_GLOBAL_HOOK__"],
                version_extractors=[r'react[./-](\d+\.\d+\.\d+)'],
                confidence=0.9,
            ),
            TechSignature(
                name="Vue.js",
                category="framework",
                html_patterns=[r'data-v-', r'vue\.js', r'vue\.runtime', r'vue\.min\.js'],
                script_patterns=[r'vue\.js', r'vue\.runtime', r'vue\.min\.js', r'vue/dist/vue'],
                js_vars=["Vue", "__VUE_DEVTOOLS_GLOBAL_HOOK__"],
                version_extractors=[r'vue[./-](\d+\.\d+\.\d+)'],
                confidence=0.9,
            ),
            TechSignature(
                name="Angular",
                category="framework",
                html_patterns=[r'ng-version', r'ng-app', r'angular\.js', r'angular\.min\.js'],
                script_patterns=[r'angular\.js', r'angular\.min\.js', r'@angular/'],
                js_vars=["angular", "ng"],
                version_extractors=[r'angular[./-](\d+\.\d+\.\d+)'],
                confidence=0.9,
            ),
            TechSignature(
                name="Svelte",
                category="framework",
                html_patterns=[r'svelte-', r'svelte\.js'],
                script_patterns=[r'svelte\.js', r'svelte/runtime'],
                js_vars=["__SVELTE_DEVTOOLS__"],
                confidence=0.8,
            ),
            TechSignature(
                name="Next.js",
                category="framework",
                html_patterns=[r'_next/', r'__NEXT_DATA__', r'next\.js'],
                script_patterns=[r'_next/static/', r'next\.js'],
                js_vars=["__NEXT_DATA__"],
                implies=["React"],
                confidence=0.95,
            ),
            TechSignature(
                name="Nuxt.js",
                category="framework",
                html_patterns=[r'_nuxt/', r'nuxt\.js', r'data-nuxt'],
                script_patterns=[r'_nuxt/', r'nuxt\.js'],
                implies=["Vue.js"],
                confidence=0.95,
            ),

            # === CMS ===
            TechSignature(
                name="WordPress",
                category="cms",
                html_patterns=[
                    r'wp-content/', r'wp-includes/', r'wp-json/', r'wordpress',
                    r'generator.*wordpress', r'wp-embed\.js'
                ],
                script_patterns=[r'wp-includes/', r'wp-content/', r'wp-json/'],
                meta_patterns={"generator": r'wordpress'},
                headers={"x-powered-by": r'wordpress'},
                cookies_patterns={"wordpress_": r'.*', "wp-": r'.*'},
                version_extractors=[r'wordpress[./-](\d+\.\d+\.\d+)', r'ver=(\d+\.\d+\.\d+)'],
                confidence=1.0,
            ),
            TechSignature(
                name="Drupal",
                category="cms",
                html_patterns=[r'drupal\.js', r'drupal\.css', r'sites/default/files', r'Drupal\.settings'],
                script_patterns=[r'drupal\.js', r'drupal\.css'],
                js_vars=["Drupal", "drupalSettings"],
                meta_patterns={"generator": r'drupal'},
                headers={"x-drupal-cache": r'.*', "x-generator": r'drupal'},
                confidence=1.0,
            ),
            TechSignature(
                name="Joomla",
                category="cms",
                html_patterns=[r'joomla', r'option=com_', r'/components/', r'/modules/', r'joomla\.js'],
                meta_patterns={"generator": r'joomla'},
                headers={"x-content-encoded-by": r'joomla'},
                confidence=0.9,
            ),
            TechSignature(
                name="Magento",
                category="cms",
                html_patterns=[r'mage/cookies\.js', r'mage/translate', r'skin/frontend/', r'Magento_Customer'],
                script_patterns=[r'requirejs/require\.js', r'mage/'],
                js_vars=["Magento", "require"],
                cookies_patterns={"mage-": r'.*', "form_key": r'.*'},
                confidence=0.95,
            ),
            TechSignature(
                name="Shopify",
                category="cms",
                html_patterns=[r'shopify', r'cdn\.shopify\.com', r'Shopify\.theme', r'Shopify\.analytics'],
                script_patterns=[r'shopify\.com', r'shopify_pay'],
                js_vars=["Shopify", "shopifyAPI"],
                headers={"x-shopify-stage": r'.*', "x-shopify-request-id": r'.*'},
                confidence=0.95,
            ),

            # === SERVIDORES WEB ===
            TechSignature(
                name="Nginx",
                category="server",
                headers={"server": r'nginx'},
                confidence=0.9,
            ),
            TechSignature(
                name="Apache",
                category="server",
                headers={"server": r'apache'},
                confidence=0.9,
            ),
            TechSignature(
                name="Microsoft-IIS",
                category="server",
                headers={"server": r'iis', "x-powered-by": r'asp\.net'},
                confidence=0.9,
            ),
            TechSignature(
                name="LiteSpeed",
                category="server",
                headers={"server": r'litespeed'},
                confidence=0.9,
            ),
            TechSignature(
                name="OpenResty",
                category="server",
                headers={"server": r'openresty'},
                confidence=0.9,
            ),

            # === CDNs ===
            TechSignature(
                name="Cloudflare",
                category="cdn",
                headers={
                    "server": r'cloudflare',
                    "cf-ray": r'.*',
                    "cf-cache-status": r'.*',
                    "cf-request-id": r'.*',
                },
                confidence=1.0,
            ),
            TechSignature(
                name="AWS CloudFront",
                category="cdn",
                headers={"server": r'cloudfront', "x-amz-cf-id": r'.*', "x-amz-cf-pop": r'.*'},
                confidence=0.95,
            ),
            TechSignature(
                name="Akamai",
                category="cdn",
                headers={"server": r'akamai', "x-akamai": r'.*', "akamai-origin-hop": r'.*'},
                confidence=0.9,
            ),
            TechSignature(
                name="Fastly",
                category="cdn",
                headers={"server": r'fastly', "x-served-by": r'.*', "fastly-": r'.*'},
                confidence=0.9,
            ),

            # === ANALYTICS ===
            TechSignature(
                name="Google Analytics",
                category="analytics",
                html_patterns=[r'google-analytics\.com/analytics\.js', r'gtag\(', r'ga\(', r'gtm\.js'],
                script_patterns=[r'google-analytics\.com', r'googletagmanager\.com'],
                js_vars=["ga", "gtag", "dataLayer", "GoogleAnalyticsObject"],
                confidence=0.95,
            ),
            TechSignature(
                name="Google Tag Manager",
                category="analytics",
                html_patterns=[r'googletagmanager\.com/gtm\.js', r'GTM-[A-Z0-9]+'],
                script_patterns=[r'googletagmanager\.com'],
                js_vars=["google_tag_manager", "dataLayer"],
                confidence=0.95,
            ),
            TechSignature(
                name="Facebook Pixel",
                category="analytics",
                html_patterns=[r'connect\.facebook\.net', r'fbq\(', r'facebook\.net/tr'],
                script_patterns=[r'connect\.facebook\.net', r'facebook\.net'],
                js_vars=["fbq", "_fbq"],
                confidence=0.9,
            ),
            TechSignature(
                name="Hotjar",
                category="analytics",
                script_patterns=[r'hotjar\.com', r'hj\.js'],
                js_vars=["hj", "_hj"],
                confidence=0.9,
            ),
            TechSignature(
                name="Matomo (Piwik)",
                category="analytics",
                script_patterns=[r'matomo\.js', r'piwik\.js'],
                js_vars=["_paq", "Piwik", "Matomo"],
                confidence=0.9,
            ),

            # === JAVASCRIPT LIBRARIES ===
            TechSignature(
                name="jQuery",
                category="javascript",
                script_patterns=[r'jquery[./-](\d+\.\d+\.\d+)', r'jquery\.min\.js', r'jquery\.js'],
                js_vars=["jQuery", "$"],
                version_extractors=[r'jquery[./-](\d+\.\d+\.\d+)'],
                confidence=0.95,
            ),
            TechSignature(
                name="Bootstrap",
                category="javascript",
                html_patterns=[r'bootstrap[./-](\d+\.\d+\.\d+)', r'bootstrap\.min\.css', r'bootstrap\.min\.js'],
                script_patterns=[r'bootstrap\.min\.js', r'bootstrap\.js'],
                meta_patterns={},
                confidence=0.9,
            ),
            TechSignature(
                name="Lodash",
                category="javascript",
                script_patterns=[r'lodash[./-](\d+\.\d+\.\d+)', r'lodash\.min\.js'],
                js_vars=["_", "lodash"],
                version_extractors=[r'lodash[./-](\d+\.\d+\.\d+)'],
                confidence=0.8,
            ),
            TechSignature(
                name="Moment.js",
                category="javascript",
                script_patterns=[r'moment[./-](\d+\.\d+\.\d+)', r'moment\.min\.js'],
                js_vars=["moment"],
                version_extractors=[r'moment[./-](\d+\.\d+\.\d+)'],
                confidence=0.8,
            ),

            # === BACKEND / LENGUAJES ===
            TechSignature(
                name="PHP",
                category="language",
                headers={"x-powered-by": r'php'},
                html_patterns=[r'\.php', r'phpsessid'],
                cookies_patterns={"phpsessid": r'.*'},
                confidence=0.8,
            ),
            TechSignature(
                name="Python",
                category="language",
                headers={"server": r'python', "x-powered-by": r'python'},
                confidence=0.7,
            ),
            TechSignature(
                name="Node.js",
                category="language",
                headers={"x-powered-by": r'express|node\.js|next\.js'},
                html_patterns=[r'__NEXT_DATA__', r'_next/'],
                confidence=0.7,
            ),
            TechSignature(
                name="ASP.NET",
                category="language",
                headers={"x-powered-by": r'asp\.net', "x-aspnet-version": r'.*', "x-aspnetmvc-version": r'.*'},
                html_patterns=[r'__VIEWSTATE', r'__EVENTVALIDATION', r'\.aspx'],
                confidence=0.9,
            ),
            TechSignature(
                name="Java",
                category="language",
                headers={"server": r'jetty|tomcat|jboss|wildfly|glassfish|weblogic', "x-powered-by": r'java|servlet|jsp'},
                confidence=0.8,
            ),
            TechSignature(
                name="Ruby on Rails",
                category="language",
                headers={"x-powered-by": r'rails', "x-runtime": r'.*'},
                html_patterns=[r'csrf-token', r'rails'],
                cookies_patterns={"_session_id": r'.*'},
                confidence=0.8,
            ),
            TechSignature(
                name="Go",
                category="language",
                headers={"server": r'go', "x-powered-by": r'go'},
                confidence=0.7,
            ),

            # === BASES DE DATOS (headers) ===
            TechSignature(
                name="Redis",
                category="database",
                headers={"server": r'redis'},
                confidence=0.7,
            ),
            TechSignature(
                name="MongoDB",
                category="database",
                headers={"server": r'mongodb'},
                confidence=0.7,
            ),

            # === OTROS ===
            TechSignature(
                name="reCAPTCHA",
                category="security",
                script_patterns=[r'recaptcha', r'grecaptcha', r'google\.com/recaptcha'],
                js_vars=["grecaptcha"],
                confidence=0.95,
            ),
            TechSignature(
                name="Webpack",
                category="build_tool",
                script_patterns=[r'webpack', r'__webpack_require__', r'webpackJsonp'],
                js_vars=["webpackChunk", "__webpack_modules__", "webpackJsonp"],
                confidence=0.8,
            ),
            TechSignature(
                name="Vite",
                category="build_tool",
                script_patterns=[r'vite', r'import\.meta\.hot', r'@vite'],
                js_vars=["import.meta.hot"],
                confidence=0.8,
            ),
        ]

    async def _init_browser(self) -> bool:
        """Inicializa navegador Playwright. Retorna True si exitoso, False si falla."""
        try:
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
            return True
        except Exception as e:
            self.logger.warning(f"Playwright no disponible, usando fallback HTTP: {e}")
            return False

    async def _fetch_page_data_playwright(self):
        """Obtiene datos de la página para análisis usando Playwright."""
        try:
            response = await self.page.goto(self.target_url, wait_until="networkidle", timeout=30000)
            if not response:
                return

            self.response_data = {
                "url": self.page.url,
                "status": response.status,
                "headers": dict(response.headers),
                "html": await self.page.content(),
            }

            # Obtener cookies
            cookies = await self._context.cookies()
            self.response_data["cookies"] = {c["name"]: c["value"] for c in cookies}

        except Exception as e:
            self.logger.warning(f"Error obteniendo datos de página (Playwright): {e}")

    async def _fetch_page_data_http(self):
        """Obtiene datos de la página para análisis usando aiohttp (fallback sin Playwright)."""
        import aiohttp
        try:
            timeout = aiohttp.ClientTimeout(total=30)
            async with aiohttp.ClientSession(
                timeout=timeout,
                headers={"User-Agent": self.config.app.user_agent}
            ) as session:
                async with session.get(self.target_url, allow_redirects=True) as response:
                    if not response:
                        return

                    html = await response.text()
                    self.response_data = {
                        "url": str(response.url),
                        "status": response.status,
                        "headers": dict(response.headers),
                        "html": html,
                    }

                    # Obtener cookies
                    cookies = {}
                    for cookie in response.cookies.values():
                        cookies[cookie.key] = cookie.value
                    self.response_data["cookies"] = cookies

        except Exception as e:
            self.logger.warning(f"Error obteniendo datos de página (HTTP fallback): {e}")

    async def _detect_technologies(self):
        """Ejecuta detección de tecnologías usando todas las firmas."""
        if not self.response_data.get("html"):
            return

        html = self.response_data["html"]
        headers = self.response_data.get("headers", {})
        cookies = self.response_data.get("cookies", {})
        url = self.response_data.get("url", "")

        # Normalizar headers a lowercase
        headers_lower = {k.lower(): v for k, v in headers.items()}
        cookies_lower = {k.lower(): v for k, v in cookies.items()}

        # Detectar con cada firma
        for sig in self.signatures:
            confidence = 0.0
            evidence = {}
            version = None

            # 1. Headers
            for header_name, pattern in sig.headers.items():
                header_lower = header_name.lower()
                if header_lower in headers_lower:
                    value = headers_lower[header_lower]
                    if re.search(pattern, value, re.IGNORECASE):
                        confidence = max(confidence, sig.confidence)
                        evidence[f"header_{header_lower}"] = value

            # 2. HTML patterns
            for pattern in sig.html_patterns:
                if re.search(pattern, html, re.IGNORECASE):
                    confidence = max(confidence, sig.confidence)
                    evidence["html"] = True
                    break

            # 3. Script patterns (buscar en script tags y URLs)
            script_tags = re.findall(r'<script[^>]*src=["\']([^"\']+)', html, re.IGNORECASE)
            all_scripts = " ".join(script_tags)
            for pattern in sig.script_patterns:
                if re.search(pattern, all_scripts, re.IGNORECASE):
                    confidence = max(confidence, sig.confidence)
                    evidence["script"] = True
                    break

            # 4. Meta tags
            for meta_name, pattern in sig.meta_patterns.items():
                meta_match = re.search(
                    rf'<meta[^>]*name=["\']{meta_name}["\'][^>]*content=["\']([^"\']+)',
                    html, re.IGNORECASE
                )
                if meta_match:
                    content = meta_match.group(1)
                    if re.search(pattern, content, re.IGNORECASE):
                        confidence = max(confidence, sig.confidence)
                        evidence[f"meta_{meta_name}"] = content

            # 5. Cookies
            for cookie_name, pattern in sig.cookies_patterns.items():
                for c_name, c_value in cookies_lower.items():
                    if cookie_name.lower() in c_name or re.search(cookie_name, c_name, re.IGNORECASE):
                        if re.search(pattern, c_value, re.IGNORECASE):
                            confidence = max(confidence, sig.confidence)
                            evidence[f"cookie_{c_name}"] = c_value

            # 6. JS Variables (evaluar en página)
            if sig.js_vars and self.page:
                for var in sig.js_vars:
                    try:
                        exists = await self.page.evaluate(f"() => typeof {var} !== 'undefined'")
                        if exists:
                            confidence = max(confidence, sig.confidence)
                            evidence[f"js_var_{var}"] = True
                    except Exception:
                        pass

            # Si se detectó con suficiente confianza
            if confidence >= 0.5:
                # Extraer versión si hay extractores
                if sig.version_extractors and not version:
                    for extractor in sig.version_extractors:
                        match = re.search(extractor, html + " " + all_scripts, re.IGNORECASE)
                        if match:
                            version = match.group(1)
                            break

                # Verificar excludes
                excluded = False
                for exc in sig.excludes:
                    if exc in self.detected_techs:
                        excluded = True
                        break

                if not excluded:
                    self.add_technology(
                        name=sig.name,
                        category=sig.category,
                        version=version,
                        confidence=confidence,
                        evidence=evidence,
                    )
                    self.detected_techs[sig.name] = Technology(
                        scan_id=self.scan_id,
                        name=sig.name,
                        category=sig.category,
                        version=version,
                        confidence=confidence,
                        evidence=json.dumps(evidence),
                    )

                    # Agregar tecnologías implicadas
                    for implied in sig.implies:
                        if implied not in self.detected_techs:
                            implied_sig = next((s for s in self.signatures if s.name == implied), None)
                            if implied_sig:
                                self.add_technology(
                                    name=implied,
                                    category=implied_sig.category,
                                    version=version,
                                    confidence=confidence * 0.8,
                                    evidence={"implied_by": sig.name},
                                )
                                self.detected_techs[implied] = Technology(
                                    scan_id=self.scan_id,
                                    name=implied,
                                    category=implied_sig.category,
                                    version=version,
                                    confidence=confidence * 0.8,
                                    evidence=json.dumps({"implied_by": sig.name}),
                                )

    def _save_technologies(self):
        """Guarda tecnologías detectadas (ya se guardan via add_technology)."""
        pass

    async def _close_browser(self):
        """Cierra navegador."""
        if hasattr(self, '_context') and self._context:
            await self._context.close()
        if hasattr(self, '_browser') and self._browser:
            await self._browser.close()
        if hasattr(self, '_playwright') and self._playwright:
            await self._playwright.stop()