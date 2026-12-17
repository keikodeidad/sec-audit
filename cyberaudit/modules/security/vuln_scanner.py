"""Módulo de escaneo de vulnerabilidades para CyberAudit Pro."""

import asyncio
import re
import hashlib
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urljoin, urlparse
from datetime import datetime

import aiohttp
from bs4 import BeautifulSoup

from cyberaudit.core.base import SecurityModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity


class VulnerabilityScannerModule(SecurityModule):
    """Escáner de vulnerabilidades web básicas."""

    # Payloads de prueba
    SQLI_PAYLOADS = [
        "'",
        '"',
        "' OR '1'='1",
        '" OR "1"="1',
        "' OR '1'='1' --",
        '" OR "1"="1" --',
        "' UNION SELECT NULL--",
        "'; WAITFOR DELAY '0:0:5'--",
        "1' AND (SELECT 1 FROM (SELECT SLEEP(5))a)--",
    ]

    XSS_PAYLOADS = [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "javascript:alert(1)",
        "<body onload=alert(1)>",
        "<input autofocus onfocus=alert(1)>",
        "<details open ontoggle=alert(1)>",
    ]

    SENSITIVE_PATHS = [
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.git/config",
        "/.git/HEAD",
        "/.gitignore",
        "/backup.zip",
        "/backup.tar.gz",
        "/dump.sql",
        "/database.sql",
        "/config.php.bak",
        "/wp-config.php.bak",
        "/docker-compose.yml",
        "/Dockerfile",
        "/jenkins.yml",
        "/.github/workflows/",
        "/.htaccess",
        "/web.config",
        "/phpinfo.php",
        "/info.php",
        "/test.php",
        "/server-status",
        "/server-info",
        "/.well-known/security.txt",
    ]

    DIRECTORY_LISTING_INDICATORS = [
        "Index of /",
        "Directory listing for",
        "<title>Index of",
        "Parent Directory",
        "[DIR]",
        "Last modified",
        "Name</a>",
        "Size</a>",
    ]

    ERROR_PATTERNS = {
        "sql": [
            r"SQL syntax.*MySQL",
            r"Warning.*mysql_.*",
            r"valid MySQL result",
            r"MySqlClient\.",
            r"PostgreSQL.*ERROR",
            r"Warning.*pg_.*",
            r"valid PostgreSQL result",
            r"Npgsql\.",
            r"Driver.* SQL[\-\_]*Server",
            r"OLE DB.* SQL Server",
            r"(\W|\A)SQL Server.*Driver",
            r"Warning.*mssql_.*",
            r"Unclosed quotation mark",
            r"Microsoft Access Driver",
            r"JET Database",
            r"Access Database Engine",
            r"ODBC.*Access",
            r"SQLite/JDBCDriver",
            r"SQLite.Exception",
            r"System.Data.SQLite.SQLiteException",
            r"Warning.*sqlite_.*",
            r"Warning.*SQLite3::",
            r"\[SQLite error\]",
        ],
        "xss": [
            r"<script>alert\(1\)</script>",
            r"<img src=x onerror=alert\(1\)>",
        ],
    }

    @property
    def module_name(self) -> str:
        return "vulnerability_scanner"

    async def run(self) -> ModuleResult:
        self.logger.info(f"Iniciando escaneo de vulnerabilidades en: {self.target_url}")

        if not self._is_enabled("security.vulnerability_scanner"):
            self.logger.info("Vulnerability scanner deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        try:
            config = self._get_config("security.vulnerability_scanner")

            # Crear sesión HTTP con timeouts
            timeout = aiohttp.ClientTimeout(total=config.timeout_seconds)
            connector = aiohttp.TCPConnector(limit=10, ssl=False)

            async with aiohttp.ClientSession(
                timeout=timeout,
                connector=connector,
                headers={"User-Agent": self.config.app.user_agent}
            ) as session:
                # 1. Verificar archivos sensibles
                if config.check_sensitive_files:
                    await self._check_sensitive_files(session, config.sensitive_files_list)

                # 2. Verificar listado de directorios
                if config.check_directory_listing:
                    await self._check_directory_listing(session)

                # 3. Probar SQL Injection en formularios/parámetros
                if config.check_sql_injection:
                    await self._test_sql_injection(session, config.max_payloads_per_test)

                # 4. Probar XSS reflejado
                if config.check_xss_reflected:
                    await self._test_xss_reflected(session, config.max_payloads_per_test)

                # 5. Verificar configuraciones inseguras
                if config.check_insecure_configs:
                    await self._check_insecure_configs(session)

            self.result.metadata = {
                "tests_performed": {
                    "sensitive_files": config.check_sensitive_files,
                    "directory_listing": config.check_directory_listing,
                    "sql_injection": config.check_sql_injection,
                    "xss_reflected": config.check_xss_reflected,
                    "insecure_configs": config.check_insecure_configs,
                }
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Escaneo de vulnerabilidades completado: {len(self.result.findings)} hallazgos")

        except Exception as e:
            self.logger.error(f"Error en escaneo de vulnerabilidades: {e}")
            self.result.mark_completed(success=False, error=str(e))

        return self.result

    async def _check_sensitive_files(self, session: aiohttp.ClientSession, files_list: List[str]) -> None:
        """Verifica archivos sensibles expuestos."""
        self.logger.debug("Verificando archivos sensibles...")

        base_url = self.target_url.rstrip("/")
        tasks = []

        for path in files_list:
            url = urljoin(base_url + "/", path.lstrip("/"))
            tasks.append(self._fetch_and_check(session, url, path))

        # Ejecutar en batches para no saturar
        batch_size = 10
        for i in range(0, len(tasks), batch_size):
            batch = tasks[i:i + batch_size]
            results = await asyncio.gather(*batch, return_exceptions=True)

            for j, result in enumerate(results):
                if isinstance(result, Exception):
                    self.logger.debug(f"Error verificando {tasks[i+j]}: {result}")
                elif result:
                    url, status, content_type, content = result
                    self.add_finding(
                        category="sensitive_file_exposed",
                        title=f"Archivo sensible expuesto: {url}",
                        description=f"Se encontró archivo sensible accesible públicamente: {url} (Status: {status})",
                        severity=FindingSeverity.CRITICAL,
                        evidence={
                            "url": url,
                            "status_code": status,
                            "content_type": content_type,
                            "content_preview": content[:500] if content else "",
                            "content_hash": hashlib.md5(content.encode() if content else b"").hexdigest(),
                        },
                        recommendation="Eliminar o restringir acceso a este archivo. Mover fuera del directorio web o proteger con autenticación.",
                        cvss_score=7.5,
                        cwe_id="CWE-538",
                    )

    async def _fetch_and_check(
        self,
        session: aiohttp.ClientSession,
        url: str,
        path: str
    ) -> Optional[tuple]:
        """Realiza petición y verifica si el archivo existe."""
        try:
            async with session.get(url, allow_redirects=True) as response:
                if response.status == 200:
                    content = await response.text()
                    content_type = response.headers.get("Content-Type", "")
                    # Verificar que no sea página de error genérica
                    if len(content) > 50 and not self._is_error_page(content):
                        return (url, response.status, content_type, content)
        except Exception:
            pass
        return None

    def _is_error_page(self, content: str) -> bool:
        """Detecta si el contenido es una página de error genérica."""
        error_indicators = [
            "404 not found",
            "403 forbidden",
            "500 internal server error",
            "page not found",
            "access denied",
            "the page you requested",
        ]
        content_lower = content.lower()
        return any(indicator in content_lower for indicator in error_indicators)

    async def _check_directory_listing(self, session: aiohttp.ClientSession) -> None:
        """Verifica listado de directorios habilitado."""
        self.logger.debug("Verificando listado de directorios...")

        base_url = self.target_url.rstrip("/")
        # Probar directorios comunes
        test_dirs = ["/", "/images/", "/css/", "/js/", "/assets/", "/uploads/", "/files/", "/backup/", "/admin/"]

        for dir_path in test_dirs:
            url = urljoin(base_url + "/", dir_path.lstrip("/"))
            try:
                async with session.get(url) as response:
                    if response.status == 200:
                        content = await response.text()
                        if self._has_directory_listing(content):
                            self.add_finding(
                                category="directory_listing",
                                title=f"Listado de directorio habilitado: {url}",
                                description=f"El directorio {url} muestra listado de archivos, exponiendo estructura interna.",
                                severity=FindingSeverity.MEDIUM,
                                evidence={
                                    "url": url,
                                    "content_preview": content[:1000],
                                },
                                recommendation="Deshabilitar listado de directorios en la configuración del servidor web (Options -Indexes en Apache, autoindex off en Nginx).",
                                cvss_score=5.3,
                                cwe_id="CWE-548",
                            )
            except Exception:
                pass

    def _has_directory_listing(self, content: str) -> bool:
        """Detecta si el contenido muestra listado de directorio."""
        content_lower = content.lower()
        return any(indicator.lower() in content_lower for indicator in self.DIRECTORY_LISTING_INDICATORS)

    async def _test_sql_injection(self, session: aiohttp.ClientSession, max_payloads: int) -> None:
        """Prueba SQL Injection básico en parámetros URL y formularios."""
        self.logger.debug("Probando SQL Injection...")

        # Extraer parámetros de la URL objetivo
        parsed = urlparse(self.target_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        # Testear parámetros GET comunes
        common_params = ["id", "page", "cat", "category", "product", "item", "search", "q", "query", "keyword"]
        payloads = self.SQLI_PAYLOADS[:max_payloads]

        for param in common_params:
            for payload in payloads:
                test_url = f"{base_url}?{param}={payload}"
                try:
                    async with session.get(test_url) as response:
                        content = await response.text()
                        if self._detect_sql_error(content):
                            self.add_finding(
                                category="sql_injection",
                                title=f"Posible SQL Injection en parámetro '{param}'",
                                description=f"El parámetro '{param}' parece vulnerable a SQL Injection. Payload: {payload}",
                                severity=FindingSeverity.HIGH,
                                evidence={
                                    "url": test_url,
                                    "parameter": param,
                                    "payload": payload,
                                    "response_preview": content[:500],
                                },
                                recommendation="Usar consultas parametrizadas (prepared statements). Validar y sanitizar todas las entradas de usuario.",
                                cvss_score=8.5,
                                cwe_id="CWE-89",
                            )
                            return  # Un hallazgo por parámetro es suficiente
                except Exception:
                    pass

        # Testear formularios encontrados (requiere crawling previo)
        # TODO: Integrar con crawler para encontrar formularios

    def _detect_sql_error(self, content: str) -> bool:
        """Detecta errores de SQL en la respuesta."""
        for pattern in self.ERROR_PATTERNS["sql"]:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        return False

    async def _test_xss_reflected(self, session: aiohttp.ClientSession, max_payloads: int) -> None:
        """Prueba XSS reflejado en parámetros URL."""
        self.logger.debug("Probando XSS reflejado...")

        parsed = urlparse(self.target_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        common_params = ["search", "q", "query", "keyword", "term", "s", "name", "id"]
        payloads = self.XSS_PAYLOADS[:max_payloads]

        for param in common_params:
            for payload in payloads:
                test_url = f"{base_url}?{param}={payload}"
                try:
                    async with session.get(test_url) as response:
                        content = await response.text()
                        # Verificar si el payload se refleja sin sanitizar
                        if payload in content and not self._is_sanitized(payload, content):
                            self.add_finding(
                                category="xss_reflected",
                                title=f"Posible XSS reflejado en parámetro '{param}'",
                                description=f"El parámetro '{param}' refleja entrada de usuario sin sanitizar adecuadamente. Payload: {payload}",
                                severity=FindingSeverity.MEDIUM,
                                evidence={
                                    "url": test_url,
                                    "parameter": param,
                                    "payload": payload,
                                    "reflected_in_response": True,
                                },
                                recommendation="Implementar sanitización de salida (output encoding). Usar Content-Security-Policy. Validar entradas.",
                                cvss_score=6.1,
                                cwe_id="CWE-79",
                            )
                            return
                except Exception:
                    pass

    def _is_sanitized(self, payload: str, content: str) -> bool:
        """Verifica si el payload fue sanitizado en la respuesta."""
        # Buscar versión codificada del payload
        encoded_variants = [
            payload.replace("<", "&lt;").replace(">", "&gt;"),
            payload.replace("<", "%3C").replace(">", "%3E"),
            payload.replace('"', "&quot;").replace("'", "&#x27;"),
        ]
        return any(variant in content for variant in encoded_variants)

    async def _check_insecure_configs(self, session: aiohttp.ClientSession) -> None:
        """Verifica configuraciones inseguras en headers y metadatos."""
        self.logger.debug("Verificando configuraciones inseguras...")

        try:
            async with session.get(self.target_url) as response:
                headers = response.headers
                content = await response.text()

                # Verificar server header
                server = headers.get("Server", "")
                if server:
                    self.add_finding(
                        category="information_disclosure",
                        title="Header Server expone información de versión",
                        description=f"El header 'Server' revela: {server}",
                        severity=FindingSeverity.LOW,
                        evidence={"header": "Server", "value": server},
                        recommendation="Ocultar o modificar el header Server. En Apache: ServerTokens Prod. En Nginx: server_tokens off.",
                        cvss_score=2.6,
                        cwe_id="CWE-200",
                    )

                # Verificar X-Powered-By
                powered_by = headers.get("X-Powered-By", "")
                if powered_by:
                    self.add_finding(
                        category="information_disclosure",
                        title="Header X-Powered-By expone tecnología",
                        description=f"El header 'X-Powered-By' revela: {powered_by}",
                        severity=FindingSeverity.LOW,
                        evidence={"header": "X-Powered-By", "value": powered_by},
                        recommendation="Deshabilitar header X-Powered-By. En PHP: expose_php = Off.",
                        cvss_score=2.6,
                        cwe_id="CWE-200",
                    )

                # Verificar cookies sin flags seguros
                set_cookie = headers.get("Set-Cookie", "")
                if set_cookie:
                    self._analyze_cookies(set_cookie)

                # Verificar si HTTPS no está forzado
                if parsed.scheme == "http":
                    self.add_finding(
                        category="insecure_config",
                        title="Sitio accesible vía HTTP sin redirección a HTTPS",
                        description="El sitio no fuerza HTTPS, exponiendo tráfico a interceptación.",
                        severity=FindingSeverity.MEDIUM,
                        evidence={"url": self.target_url},
                        recommendation="Implementar redirección HTTP → HTTPS. Configurar HSTS.",
                        cvss_score=5.9,
                        cwe_id="CWE-319",
                    )

        except Exception as e:
            self.logger.debug(f"Error verificando configs inseguras: {e}")

    def _analyze_cookies(self, cookie_header: str) -> None:
        """Analiza cookies por flags de seguridad faltantes."""
        cookies = cookie_header.split(", ")
        for cookie in cookies:
            cookie_lower = cookie.lower()
            issues = []

            if "secure" not in cookie_lower:
                issues.append("falta flag Secure")
            if "httponly" not in cookie_lower:
                issues.append("falta flag HttpOnly")
            if "samesite" not in cookie_lower:
                issues.append("falta flag SameSite")

            if issues:
                self.add_finding(
                    category="insecure_cookie",
                    title=f"Cookie insegura: {', '.join(issues)}",
                    description=f"Cookie detectada sin flags de seguridad: {cookie[:100]}",
                    severity=FindingSeverity.MEDIUM,
                    evidence={"cookie": cookie, "issues": issues},
                    recommendation="Configurar cookies con flags: Secure, HttpOnly, SameSite=Strict (o Lax).",
                    cvss_score=4.3,
                    cwe_id="CWE-614",
                )