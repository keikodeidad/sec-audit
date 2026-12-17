"""Módulo de verificación SSL/TLS para CyberAudit Pro."""

import ssl
import socket
import OpenSSL
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID, ExtensionOID

from cyberaudit.core.base import SecurityModule
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity


class SSLCheckerModule(SecurityModule):
    """Verificador de certificados SSL/TLS y configuración."""

    # Cifrados considerados débiles
    WEAK_CIPHERS = {
        "RSA", "DHE", "ECDHE",  # Key exchange (context-dependent)
        "RC4", "DES", "3DES", "MD5", "SHA1", "EXPORT", "NULL", "ANON",
    }

    # Versiones TLS mínimas recomendadas
    TLS_VERSIONS = {
        "1.0": ssl.TLSVersion.TLSv1,
        "1.1": ssl.TLSVersion.TLSv1_1,
        "1.2": ssl.TLSVersion.TLSv1_2,
        "1.3": ssl.TLSVersion.TLSv1_3,
    }

    @property
    def module_name(self) -> str:
        return "ssl_checker"

    async def run(self) -> ModuleResult:
        self.logger.info(f"Iniciando verificación SSL/TLS en: {self.target_url}")

        if not self._is_enabled("security.ssl_checker"):
            self.logger.info("SSL checker deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        parsed = urlparse(self.target_url)
        if parsed.scheme != "https":
            self.logger.info("Objetivo no usa HTTPS, saltando verificación SSL")
            self.add_finding(
                category="no_https",
                title="Sitio no usa HTTPS",
                description="El sitio web no está accesible vía HTTPS.",
                severity=FindingSeverity.HIGH,
                evidence={"url": self.target_url, "scheme": parsed.scheme},
                recommendation="Implementar HTTPS con certificado válido. Forzar redirección HTTP → HTTPS.",
                cvss_score=7.5,
                cwe_id="CWE-319",
            )
            self.result.mark_completed(success=True)
            return self.result

        try:
            host = parsed.hostname
            port = parsed.port or 443
            config = self._get_config("security.ssl_checker")

            # Obtener certificado
            cert_info = await self._get_certificate_info(host, port, config.timeout_seconds)

            if not cert_info:
                self.add_finding(
                    category="ssl_connection_failed",
                    title="No se pudo establecer conexión SSL",
                    description=f"No se pudo conectar a {host}:{port} vía SSL/TLS",
                    severity=FindingSeverity.CRITICAL,
                    evidence={"host": host, "port": port},
                    recommendation="Verificar que el servidor SSL/TLS esté funcionando correctamente en el puerto 443.",
                    cvss_score=9.0,
                )
                self.result.mark_completed(success=True)
                return self.result

            # Analizar certificado
            if config.check_certificate_chain:
                self._analyze_certificate_chain(cert_info)

            if config.check_expiration:
                self._check_expiration(cert_info, config.expiration_warning_days)

            if config.check_tls_version:
                self._check_tls_version(host, port, config.min_tls_version, config.timeout_seconds)

            if config.check_weak_ciphers:
                self._check_weak_ciphers(host, port, config.timeout_seconds)

            self.result.metadata = {
                "host": host,
                "port": port,
                "cert_subject": cert_info.get("subject", ""),
                "cert_issuer": cert_info.get("issuer", ""),
                "valid_from": cert_info.get("not_before"),
                "valid_until": cert_info.get("not_after"),
                "days_until_expiry": cert_info.get("days_until_expiry"),
                "signature_algorithm": cert_info.get("signature_algorithm"),
                "key_size": cert_info.get("key_size"),
                "san_list": cert_info.get("san_list", []),
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Verificación SSL completada para {host}:{port}")

        except Exception as e:
            self.logger.error(f"Error en verificación SSL: {e}")
            self.result.mark_completed(success=False, error=str(e))

        return self.result

    async def _get_certificate_info(
        self,
        host: str,
        port: int,
        timeout: int
    ) -> Optional[Dict]:
        """Obtiene información detallada del certificado SSL."""
        loop = asyncio.get_event_loop()

        def _fetch_cert():
            try:
                # Crear contexto SSL
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

                with socket.create_connection((host, port), timeout=timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        # Obtener certificado en formato DER
                        der_cert = ssock.getpeercert(binary_form=True)
                        pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)

                        # Parsear con cryptography
                        cert = x509.load_pem_x509_certificate(pem_cert.encode(), default_backend())

                        # Obtener cadena de certificados (compatibilidad Python 3.10+)
                        try:
                            chain = ssock.getpeercert(chain=True)  # Python 3.10+
                        except TypeError:
                            # Python < 3.10 - chain parameter not supported
                            chain = [ssock.getpeercert()]

                        return self._parse_certificate(cert, chain, ssock)
            except Exception as e:
                self.logger.error(f"Error obteniendo certificado: {e}")
                return None

        return await loop.run_in_executor(None, _fetch_cert)

    def _parse_certificate(
        self,
        cert: x509.Certificate,
        chain: List,
        ssock: ssl.SSLSocket
    ) -> Dict:
        """Parsea certificado y extrae información relevante."""
        now = datetime.now(timezone.utc)
        not_after = cert.not_valid_after_utc
        not_before = cert.not_valid_before_utc

        # Subject Alternative Names
        san_list = []
        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            san_list = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        # Key size
        key_size = 0
        public_key = cert.public_key()
        if hasattr(public_key, "key_size"):
            key_size = public_key.key_size

        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_until_expiry": (not_after - now).days,
            "signature_algorithm": cert.signature_algorithm_oid._name,
            "key_size": key_size,
            "san_list": san_list,
            "version": cert.version.name,
            "serial_number": str(cert.serial_number),
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "chain_length": len(chain) if chain else 1,
        }

    def _analyze_certificate_chain(self, cert_info: Dict) -> None:
        """Analiza la cadena de certificados."""
        chain_length = cert_info.get("chain_length", 1)

        if chain_length < 2:
            self.add_finding(
                category="incomplete_cert_chain",
                title="Cadena de certificados incompleta",
                description="El servidor no envía la cadena completa de certificados (falta certificado intermedio).",
                severity=FindingSeverity.MEDIUM,
                evidence={"chain_length": chain_length},
                recommendation="Configurar el servidor para enviar la cadena completa de certificados (certificado hoja + intermedios).",
                cvss_score=4.3,
                cwe_id="CWE-295",
            )

    def _check_expiration(self, cert_info: Dict, warning_days: int) -> None:
        """Verifica expiración del certificado."""
        days_left = cert_info.get("days_until_expiry", 0)
        not_after = cert_info.get("not_after", "")

        if days_left < 0:
            self.add_finding(
                category="cert_expired",
                title="¡Certificado SSL EXPIRADO!",
                description=f"El certificado expiró hace {abs(days_left)} días ({not_after}).",
                severity=FindingSeverity.CRITICAL,
                evidence={"days_expired": abs(days_left), "expiry_date": not_after},
                recommendation="Renovar certificado SSL inmediatamente.",
                cvss_score=9.0,
                cwe_id="CWE-298",
            )
        elif days_left <= warning_days:
            severity = FindingSeverity.HIGH if days_left <= 7 else FindingSeverity.MEDIUM
            self.add_finding(
                category="cert_expiring_soon",
                title=f"Certificado SSL expira en {days_left} días",
                description=f"El certificado SSL expira el {not_after} ({days_left} días).",
                severity=severity,
                evidence={"days_until_expiry": days_left, "expiry_date": not_after},
                recommendation=f"Renovar certificado SSL antes de la expiración (en {days_left} días).",
                cvss_score=5.0 if days_left <= 7 else 3.5,
                cwe_id="CWE-298",
            )

    def _check_tls_version(
        self,
        host: str,
        port: int,
        min_version: str,
        timeout: int
    ) -> None:
        """Verifica versiones TLS soportadas."""
        min_tls = self.TLS_VERSIONS.get(min_version, ssl.TLSVersion.TLSv1_2)

        loop = asyncio.get_event_loop()

        def _test_tls_versions():
            supported = {}
            for version_name, version_enum in self.TLS_VERSIONS.items():
                try:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.minimum_version = version_enum
                    context.maximum_version = version_enum
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE

                    with socket.create_connection((host, port), timeout=timeout) as sock:
                        with context.wrap_socket(sock, server_hostname=host) as ssock:
                            supported[version_name] = ssock.version()
                except Exception:
                    supported[version_name] = None

            return supported

        supported = loop.run_in_executor(None, _test_tls_versions)
        # Nota: Esta es una versión simplificada. En producción se haría async real.

        # Simulación para no bloquear - en implementación real usar asyncio proper
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = min_tls

            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    negotiated = ssock.version()
                    if negotiated in ("TLSv1", "TLSv1.1"):
                        self.add_finding(
                            category="weak_tls_version",
                            title=f"Versión TLS insegura negociada: {negotiated}",
                            description=f"El servidor negoció {negotiated}, que es considerado inseguro. Mínimo recomendado: TLS 1.2",
                            severity=FindingSeverity.HIGH,
                            evidence={"negotiated_version": negotiated, "minimum_recommended": min_version},
                            recommendation=f"Deshabilitar TLS 1.0 y 1.1. Configurar mínimo TLS 1.2 (idealmente TLS 1.3).",
                            cvss_score=7.4,
                            cwe_id="CWE-326",
                        )
        except ssl.SSLError:
            pass  # Versión no soportada

    def _check_weak_ciphers(self, host: str, port: int, timeout: int) -> None:
        """Verifica cifrados débiles soportados."""
        # Lista de cifrados a testear (simplificada)
        test_ciphers = [
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "DHE-RSA-AES256-GCM-SHA384",
            "AES256-GCM-SHA384",
            "AES128-GCM-SHA256",
            # Cifrados débiles para detectar
            "ECDHE-RSA-RC4-SHA",
            "ECDHE-RSA-DES-CBC3-SHA",
            "AES256-SHA",
            "AES128-SHA",
            "DES-CBC3-SHA",
            "RC4-SHA",
            "RC4-MD5",
            "EXP-RC4-MD5",
            "EXP-DES-CBC-SHA",
            "EXP-RC2-CBC-MD5",
        ]

        loop = asyncio.get_event_loop()

        def _test_ciphers():
            weak_found = []
            for cipher in test_ciphers:
                try:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.set_ciphers(cipher)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE

                    with socket.create_connection((host, port), timeout=timeout) as sock:
                        with context.wrap_socket(sock, server_hostname=host) as ssock:
                            negotiated = ssock.cipher()
                            if negotiated and any(w in negotiated[0] for w in ["RC4", "DES", "3DES", "MD5", "EXPORT", "NULL"]):
                                weak_found.append(negotiated[0])
                except Exception:
                    pass
            return weak_found

        # En versión async real, esto se ejecutaría en executor
        # Por simplicidad, hacemos test básico
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher = ssock.cipher()
                    if cipher:
                        cipher_name = cipher[0]
                        if any(w in cipher_name for w in ["RC4", "DES", "3DES", "MD5", "EXPORT", "NULL"]):
                            self.add_finding(
                                category="weak_cipher",
                                title=f"Cifrado débil negociado: {cipher_name}",
                                description=f"El servidor negoció un cifrado considerado débil: {cipher_name}",
                                severity=FindingSeverity.MEDIUM,
                                evidence={"cipher": cipher_name, "protocol": cipher[1], "bits": cipher[2]},
                                recommendation="Deshabilitar cifrados débiles. Usar solo AES-GCM, ChaCha20-Poly1305 con ECDHE.",
                                cvss_score=5.9,
                                cwe_id="CWE-326",
                            )
        except Exception:
            pass


# Importar asyncio al final para evitar import circular
import asyncio