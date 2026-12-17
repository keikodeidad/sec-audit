"""Módulo de análisis de headers de seguridad para CyberAudit Pro."""

import asyncio
import aiohttp
from typing import Dict, List, Optional, Any
from urllib.parse import urlparse

from cyberaudit.core.base import SecurityModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity


class HeadersAnalyzerModule(SecurityModule):
    """Analizador de headers de seguridad HTTP."""

    # Headers de seguridad críticos y su configuración esperada
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {
            "required": True,
            "description": "HTTP Strict Transport Security (HSTS) - Fuerza HTTPS",
            "check_func": "_check_hsts",
            "weight": 20,
        },
        "Content-Security-Policy": {
            "required": True,
            "description": "Content Security Policy (CSP) - Previene XSS e inyección de código",
            "check_func": "_check_csp",
            "weight": 20,
        },
        "X-Frame-Options": {
            "required": True,
            "description": "Previene clickjacking controlando framing",
            "check_func": "_check_xfo",
            "weight": 15,
        },
        "X-Content-Type-Options": {
            "required": True,
            "description": "Previene MIME type sniffing",
            "check_func": "_check_xcto",
            "weight": 10,
        },
        "X-XSS-Protection": {
            "required": False,  # Deprecated pero aún útil
            "description": "Filtro XSS del navegador (legacy)",
            "check_func": "_check_xxp",
            "weight": 5,
        },
        "Referrer-Policy": {
            "required": True,
            "description": "Controla información de Referrer enviada",
            "check_func": "_check_referrer_policy",
            "weight": 10,
        },
        "Permissions-Policy": {
            "required": True,
            "description": "Controla características y APIs del navegador (antes Feature-Policy)",
            "check_func": "_check_permissions_policy",
            "weight": 10,
        },
        "Cross-Origin-Embedder-Policy": {
            "required": False,
            "description": "Aislamiento de origen cruzado para embeddings",
            "check_func": "_check_coep",
            "weight": 5,
        },
        "Cross-Origin-Opener-Policy": {
            "required": False,
            "description": "Aislamiento de contexto de navegación",
            "check_func": "_check_coop",
            "weight": 5,
        },
        "Cross-Origin-Resource-Policy": {
            "required": False,
            "description": "Controla carga de recursos cross-origin",
            "check_func": "_check_corp",
            "weight": 5,
        },
    }

    # Headers que revelan información
    INFO_DISCLOSURE_HEADERS = {
        "Server": "Expone versión del servidor web",
        "X-Powered-By": "Expone tecnología backend",
        "X-AspNet-Version": "Expone versión ASP.NET",
        "X-AspNetMvc-Version": "Expone versión ASP.NET MVC",
        "X-Runtime": "Expone tiempo de ejecución (Rails)",
        "X-Version": "Expone versión de aplicación",
        "X-Generator": "Expone generador (CMS)",
        "X-Drupal-Cache": "Expone Drupal",
        "X-Varnish": "Expone Varnish cache",
        "Via": "Expone proxies intermedios",
    }

    @property
    def module_name(self) -> str:
        return "headers_analyzer"

    async def run(self) -> ModuleResult:
        self.logger.info(f"Iniciando análisis de headers en: {self.target_url}")

        if not self._is_enabled("security.headers_analyzer"):
            self.logger.info("Headers analyzer deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        try:
            timeout = aiohttp.ClientTimeout(total=15)
            async with aiohttp.ClientSession(
                timeout=timeout,
                headers={"User-Agent": self.config.app.user_agent}
            ) as session:
                # Obtener headers con HEAD y GET (algunos headers solo en GET)
                headers = await self._fetch_headers(session)
                self._analyze_headers(headers)

            # Calcular score
            score = self._calculate_score()
            self.result.metadata = {
                "security_score": score,
                "headers_found": list(headers.keys()),
                "total_checks": len(self.SECURITY_HEADERS),
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Análisis de headers completado. Score: {score}/100")

        except Exception as e:
            self.logger.error(f"Error en análisis de headers: {e}")
            self.result.mark_completed(success=False, error=str(e))

        return self.result

    async def _fetch_headers(self, session: aiohttp.ClientSession) -> Dict[str, str]:
        """Obtiene headers HTTP combinando HEAD y GET."""
        headers = {}

        # Primero HEAD request
        try:
            async with session.head(self.target_url, allow_redirects=True) as resp:
                headers.update(resp.headers)
        except Exception:
            pass

        # Luego GET para headers que solo aparecen en respuesta completa
        try:
            async with session.get(self.target_url, allow_redirects=True) as resp:
                headers.update(resp.headers)
        except Exception as e:
            self.logger.debug(f"Error en GET para headers: {e}")

        return {k.lower(): v for k, v in headers.items()}

    def _analyze_headers(self, headers: Dict[str, str]) -> None:
        """Analiza todos los headers de seguridad."""
        found_headers = set(headers.keys())

        # 1. Verificar headers de seguridad requeridos
        for header_name, config in self.SECURITY_HEADERS.items():
            header_lower = header_name.lower()
            check_func = getattr(self, config["check_func"])

            if header_lower in found_headers:
                value = headers[header_lower]
                check_func(header_name, value, True)
            else:
                if config["required"]:
                    self.add_finding(
                        category="missing_security_header",
                        title=f"Header de seguridad faltante: {header_name}",
                        description=f"{config['description']}. No está presente en la respuesta.",
                        severity=FindingSeverity.MEDIUM,
                        evidence={"header": header_name, "present": False},
                        recommendation=self._get_header_recommendation(header_name),
                        cvss_score=5.0,
                        cwe_id="CWE-693",
                    )
                else:
                    # Header opcional no presente - solo info
                    self.add_finding(
                        category="optional_header_missing",
                        title=f"Header opcional no implementado: {header_name}",
                        description=f"{config['description']}. Recomendado para defensa en profundidad.",
                        severity=FindingSeverity.INFO,
                        evidence={"header": header_name, "present": False},
                        recommendation=self._get_header_recommendation(header_name),
                    )

        # 2. Verificar headers que filtran información
        for header_name, description in self.INFO_DISCLOSURE_HEADERS.items():
            header_lower = header_name.lower()
            if header_lower in found_headers:
                self.add_finding(
                    category="information_disclosure_header",
                    title=f"Header que filtra información: {header_name}",
                    description=f"{description}. Valor: {headers[header_lower]}",
                    severity=FindingSeverity.LOW,
                    evidence={"header": header_name, "value": headers[header_lower]},
                    recommendation=f"Eliminar u ofuscar header {header_name}.",
                    cvss_score=2.6,
                    cwe_id="CWE-200",
                )

        # 3. Verificar cookies
        self._analyze_cookies(headers)

    def _check_hsts(self, name: str, value: str, present: bool) -> None:
        """Valida header Strict-Transport-Security."""
        if not present:
            return

        issues = []
        max_age = 0

        # Parsear directivas
        directives = [d.strip() for d in value.split(";")]
        for directive in directives:
            if directive.startswith("max-age="):
                try:
                    max_age = int(directive.split("=")[1])
                except ValueError:
                    issues.append("max-age inválido")
            elif directive == "includeSubDomains":
                pass  # Bueno
            elif directive == "preload":
                pass  # Bueno

        min_age = self._get_config("security.headers_analyzer.scoring.hsts_max_age_min", 31536000)
        if max_age < min_age:
            issues.append(f"max-age demasiado bajo ({max_age} < {min_age} segundos)")

        if issues:
            self.add_finding(
                category="weak_hsts",
                title="HSTS configurado incorrectamente",
                description=f"Strict-Transport-Security tiene problemas: {', '.join(issues)}. Valor: {value}",
                severity=FindingSeverity.MEDIUM,
                evidence={"header": name, "value": value, "issues": issues, "max_age": max_age},
                recommendation=f"Configurar max-age >= {min_age} (1 año), includeSubDomains y preload.",
                cvss_score=4.3,
            )
        else:
            self.add_finding(
                category="hsts_ok",
                title="HSTS configurado correctamente",
                description=f"Strict-Transport-Security presente y bien configurado. max-age: {max_age}s",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value, "max_age": max_age},
            )

    def _check_csp(self, name: str, value: str, present: bool) -> None:
        """Valida Content-Security-Policy."""
        if not present:
            return

        issues = []
        directives = [d.strip() for d in value.split(";") if d.strip()]

        # Verificar directivas peligrosas
        unsafe_inline = False
        unsafe_eval = False
        has_default_src = False

        for directive in directives:
            parts = directive.split()
            if not parts:
                continue

            dir_name = parts[0]
            dir_values = parts[1:] if len(parts) > 1 else []

            if dir_name == "default-src":
                has_default_src = True

            if "'unsafe-inline'" in dir_values:
                unsafe_inline = True
            if "'unsafe-eval'" in dir_values:
                unsafe_eval = True

        if not has_default_src:
            issues.append("falta default-src")

        if unsafe_inline:
            issues.append("usa 'unsafe-inline' (riesgo XSS)")
        if unsafe_eval:
            issues.append("usa 'unsafe-eval' (riesgo inyección código)")

        severity = FindingSeverity.MEDIUM if (unsafe_inline or unsafe_eval) else FindingSeverity.LOW

        if issues:
            self.add_finding(
                category="weak_csp",
                title="CSP configurado con directivas inseguras",
                description=f"Content-Security-Policy tiene problemas: {', '.join(issues)}. Valor: {value[:200]}",
                severity=severity,
                evidence={"header": name, "value": value, "issues": issues},
                recommendation="Eliminar 'unsafe-inline' y 'unsafe-eval'. Usar nonces/hashes para scripts inline. Definir default-src restrictivo.",
                cvss_score=5.0 if (unsafe_inline or unsafe_eval) else 3.5,
            )
        else:
            self.add_finding(
                category="csp_ok",
                title="CSP configurado correctamente",
                description="Content-Security-Policy presente sin directivas inseguras obvias.",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value[:200]},
            )

    def _check_xfo(self, name: str, value: str, present: bool) -> None:
        """Valida X-Frame-Options."""
        if not present:
            return

        value_upper = value.upper()
        if value_upper not in ["DENY", "SAMEORIGIN"]:
            self.add_finding(
                category="weak_xfo",
                title="X-Frame-Options con valor inseguro",
                description=f"Valor '{value}' no es seguro. Debe ser DENY o SAMEORIGIN.",
                severity=FindingSeverity.MEDIUM,
                evidence={"header": name, "value": value},
                recommendation="Establecer X-Frame-Options: DENY (o SAMEORIGIN si se necesita framing interno).",
                cvss_score=4.3,
            )
        else:
            self.add_finding(
                category="xfo_ok",
                title="X-Frame-Options configurado correctamente",
                description=f"X-Frame-Options: {value}",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _check_xcto(self, name: str, value: str, present: bool) -> None:
        """Valida X-Content-Type-Options."""
        if not present:
            return

        if value.lower() != "nosniff":
            self.add_finding(
                category="weak_xcto",
                title="X-Content-Type-Options mal configurado",
                description=f"Valor '{value}' no es válido. Debe ser 'nosniff'.",
                severity=FindingSeverity.LOW,
                evidence={"header": name, "value": value},
                recommendation="Establecer X-Content-Type-Options: nosniff",
                cvss_score=3.1,
            )
        else:
            self.add_finding(
                category="xcto_ok",
                title="X-Content-Type-Options configurado correctamente",
                description="X-Content-Type-Options: nosniff",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _check_xxp(self, name: str, value: str, present: bool) -> None:
        """Valida X-XSS-Protection (legacy)."""
        if not present:
            return

        # Valor recomendado: "1; mode=block"
        if "mode=block" not in value:
            self.add_finding(
                category="weak_xxp",
                title="X-XSS-Protection sin mode=block",
                description=f"Valor '{value}' no usa mode=block. Menos efectivo.",
                severity=FindingSeverity.LOW,
                evidence={"header": name, "value": value},
                recommendation="Usar X-XSS-Protection: 1; mode=block (aunque CSP es preferible).",
                cvss_score=2.5,
            )
        else:
            self.add_finding(
                category="xxp_ok",
                title="X-XSS-Protection configurado",
                description=f"X-XSS-Protection: {value}",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _check_referrer_policy(self, name: str, value: str, present: bool) -> None:
        """Valida Referrer-Policy."""
        if not present:
            return

        # Valores seguros recomendados
        secure_values = [
            "no-referrer",
            "no-referrer-when-downgrade",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "same-origin",
        ]

        if value.lower() not in secure_values:
            self.add_finding(
                category="weak_referrer_policy",
                title="Referrer-Policy con valor poco restrictivo",
                description=f"Valor '{value}' puede filtrar información sensible en referrer.",
                severity=FindingSeverity.LOW,
                evidence={"header": name, "value": value},
                recommendation="Usar 'strict-origin-when-cross-origin' o 'no-referrer'.",
                cvss_score=3.1,
            )
        else:
            self.add_finding(
                category="referrer_policy_ok",
                title="Referrer-Policy configurado correctamente",
                description=f"Referrer-Policy: {value}",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _check_permissions_policy(self, name: str, value: str, present: bool) -> None:
        """Valida Permissions-Policy."""
        if not present:
            return

        # Verificar que restringe características sensibles
        sensitive_features = ["camera", "microphone", "geolocation", "payment", "usb", "magnetometer", "gyroscope"]
        issues = []

        for feature in sensitive_features:
            if f"{feature}=()" not in value and f"{feature}=*" not in value and feature not in value:
                issues.append(f"{feature} no restringido")

        if issues:
            self.add_finding(
                category="weak_permissions_policy",
                title="Permissions-Policy no restringe características sensibles",
                description=f"Características sin restringir: {', '.join(issues[:5])}",
                severity=FindingSeverity.LOW,
                evidence={"header": name, "value": value, "issues": issues},
                recommendation="Restringir características sensibles: camera=(), microphone=(), geolocation=(), etc.",
                cvss_score=2.5,
            )
        else:
            self.add_finding(
                category="permissions_policy_ok",
                title="Permissions-Policy configurado",
                description="Permissions-Policy restringe características sensibles.",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _check_coep(self, name: str, value: str, present: bool) -> None:
        """Valida Cross-Origin-Embedder-Policy."""
        if not present:
            return

        if value.lower() != "require-corp":
            self.add_finding(
                category="weak_coep",
                title="COEP no configurado como require-corp",
                description=f"Valor '{value}' no proporciona aislamiento completo.",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
                recommendation="Considerar Cross-Origin-Embedder-Policy: require-corp para aislamiento cross-origin.",
            )
        else:
            self.add_finding(
                category="coep_ok",
                title="COEP configurado correctamente",
                description="Cross-Origin-Embedder-Policy: require-corp",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _check_coop(self, name: str, value: str, present: bool) -> None:
        """Valida Cross-Origin-Opener-Policy."""
        if not present:
            return

        if value.lower() not in ["same-origin", "same-origin-allow-popups"]:
            self.add_finding(
                category="weak_coop",
                title="COOP con valor poco restrictivo",
                description=f"Valor '{value}' no aísla completamente el contexto.",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
                recommendation="Usar Cross-Origin-Opener-Policy: same-origin.",
            )
        else:
            self.add_finding(
                category="coop_ok",
                title="COOP configurado correctamente",
                description=f"Cross-Origin-Opener-Policy: {value}",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _check_corp(self, name: str, value: str, present: bool) -> None:
        """Valida Cross-Origin-Resource-Policy."""
        if not present:
            return

        if value.lower() not in ["same-origin", "same-site"]:
            self.add_finding(
                category="weak_corp",
                title="CORP con valor poco restrictivo",
                description=f"Valor '{value}' permite carga cross-origin insegura.",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
                recommendation="Usar Cross-Origin-Resource-Policy: same-origin o same-site.",
            )
        else:
            self.add_finding(
                category="corp_ok",
                title="CORP configurado correctamente",
                description=f"Cross-Origin-Resource-Policy: {value}",
                severity=FindingSeverity.INFO,
                evidence={"header": name, "value": value},
            )

    def _analyze_cookies(self, headers: Dict[str, str]) -> None:
        """Analiza cookies por flags de seguridad."""
        set_cookie = headers.get("set-cookie", "")
        if not set_cookie:
            return

        cookies = set_cookie.split(", ")
        for cookie in cookies:
            cookie_lower = cookie.lower()
            issues = []

            if "secure" not in cookie_lower:
                issues.append("falta Secure")
            if "httponly" not in cookie_lower:
                issues.append("falta HttpOnly")
            if "samesite" not in cookie_lower:
                issues.append("falta SameSite")
            elif "samesite=none" in cookie_lower and "secure" not in cookie_lower:
                issues.append("SameSite=None requiere Secure")

            if issues:
                self.add_finding(
                    category="insecure_cookie",
                    title=f"Cookie insegura: {', '.join(issues)}",
                    description=f"Cookie sin flags de seguridad recomendados: {cookie[:100]}",
                    severity=FindingSeverity.MEDIUM,
                    evidence={"cookie": cookie, "issues": issues},
                    recommendation="Configurar cookies con: Secure, HttpOnly, SameSite=Strict (o Lax).",
                    cvss_score=4.3,
                    cwe_id="CWE-614",
                )

    def _get_header_recommendation(self, header: str) -> str:
        """Retorna recomendación para header faltante."""
        recommendations = {
            "Strict-Transport-Security": "Agregar HSTS con max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": "Implementar CSP restrictivo: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            "X-Frame-Options": "Agregar X-Frame-Options: DENY",
            "X-Content-Type-Options": "Agregar X-Content-Type-Options: nosniff",
            "X-XSS-Protection": "Agregar X-XSS-Protection: 1; mode=block",
            "Referrer-Policy": "Agregar Referrer-Policy: strict-origin-when-cross-origin",
            "Permissions-Policy": "Agregar Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()",
            "Cross-Origin-Embedder-Policy": "Considerar Cross-Origin-Embedder-Policy: require-corp",
            "Cross-Origin-Opener-Policy": "Considerar Cross-Origin-Opener-Policy: same-origin",
            "Cross-Origin-Resource-Policy": "Considerar Cross-Origin-Resource-Policy: same-origin",
        }
        return recommendations.get(header, "Configurar header según mejores prácticas de seguridad.")

    def _calculate_score(self) -> int:
        """Calcula score de seguridad basado en headers (0-100)."""
        config = self._get_config("security.headers_analyzer")
        required_headers = config.required_headers
        scoring = config.scoring

        total_weight = sum(h["weight"] for h in self.SECURITY_HEADERS.values())
        earned_weight = 0

        for finding in self.result.findings:
            if finding.category.endswith("_ok") or finding.category in ["hsts_ok", "csp_ok", "xfo_ok", "xcto_ok", "xxp_ok", "referrer_policy_ok", "permissions_policy_ok", "coep_ok", "coop_ok", "corp_ok"]:
                # Encontrar el peso del header
                header_name = finding.evidence.get("header", "") if isinstance(finding.evidence, dict) else ""
                for h_name, h_config in self.SECURITY_HEADERS.items():
                    if h_name.lower() == header_name.lower():
                        earned_weight += h_config["weight"]
                        break

        # Penalizar headers faltantes requeridos
        missing_required = sum(1 for h in required_headers if not any(f.title.endswith(h) for f in self.result.findings if f.severity == FindingSeverity.MEDIUM))

        base_score = int((earned_weight / total_weight) * 100) if total_weight > 0 else 0
        penalty = missing_required * scoring.get("missing_header_penalty", 5)

        return max(0, min(100, base_score - penalty))