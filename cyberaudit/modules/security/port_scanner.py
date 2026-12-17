"""Módulo de escaneo de puertos para CyberAudit Pro."""

import asyncio
import nmap
import socket
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime

from cyberaudit.core.base import SecurityModule, ModuleResult
from cyberaudit.core.config import get_config
from cyberaudit.core.logging import get_logger
from cyberaudit.db.database import Finding, FindingSeverity


@dataclass
class PortInfo:
    port: int
    protocol: str
    state: str
    service: str
    version: str
    product: str
    extrainfo: str
    cpe: str


class PortScannerModule(SecurityModule):
    """Escáner de puertos TCP/UDP usando nmap."""

    @property
    def module_name(self) -> str:
        return "port_scanner"

    async def run(self) -> ModuleResult:
        self.logger.info(f"Iniciando escaneo de puertos en: {self.target_url}")

        if not self._is_enabled("security.port_scanner"):
            self.logger.info("Port scanner deshabilitado en configuración")
            self.result.mark_completed(success=True)
            return self.result

        try:
            host = self._extract_host(self.target_url)
            ports_config = self._get_config("security.port_scanner")
            port_list = self._resolve_ports(ports_config.default_ports, ports_config.custom_ports)

            # Ejecutar escaneo en thread pool para no bloquear
            loop = asyncio.get_event_loop()
            scan_results = await loop.run_in_executor(
                None,
                self._run_nmap_scan,
                host,
                port_list,
                ports_config.timeout_seconds,
                ports_config.max_concurrent_scans,
                ports_config.nmap_timing_template
            )

            self._process_results(scan_results, host)

            self.result.metadata = {
                "host": host,
                "ports_scanned": len(port_list),
                "open_ports": len([p for p in scan_results if p.state == "open"]),
                "scan_type": "tcp_syn" if self._has_root() else "tcp_connect",
            }

            self.result.mark_completed(success=True)
            self.logger.info(f"Escaneo de puertos completado: {self.result.metadata['open_ports']} puertos abiertos")

        except Exception as e:
            self.logger.error(f"Error en escaneo de puertos: {e}")
            self.result.mark_completed(success=False, error=str(e))

        return self.result

    def _extract_host(self, url: str) -> str:
        """Extrae el hostname de una URL."""
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.hostname or parsed.netloc or url

    def _resolve_ports(self, preset: str, custom: str) -> str:
        """Resuelve la lista de puertos a escanear."""
        presets = {
            "common": "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5432,5900,8080",
            "top100": "1-100",
            "top1000": "1-1000",
            "all": "1-65535",
        }

        if custom:
            return custom
        return presets.get(preset, presets["top100"])

    def _has_root(self) -> bool:
        """Verifica si se ejecuta como root (para SYN scan)."""
        import os
        return os.geteuid() == 0 if hasattr(os, 'geteuid') else False

    def _run_nmap_scan(
        self,
        host: str,
        ports: str,
        timeout: int,
        max_concurrent: int,
        timing: int
    ) -> List[PortInfo]:
        """Ejecuta el escaneo nmap de forma síncrona."""
        nm = nmap.PortScanner()

        # Argumentos de nmap
        args = f"-p {ports} -T{timing} --max-retries 1 --host-timeout {timeout}s"
        if not self._has_root():
            args += " -sT"  # TCP Connect scan (no requiere root)
        else:
            args += " -sS"  # SYN scan (requiere root)

        # Agregar detección de versión y servicio
        args += " -sV --version-intensity 5"

        self.logger.debug(f"Ejecutando nmap: nmap {args} {host}")

        try:
            nm.scan(hosts=host, arguments=args)
        except nmap.PortScannerError as e:
            self.logger.error(f"Error de nmap: {e}")
            raise

        results = []
        if host in nm.all_hosts():
            host_data = nm[host]
            for proto in host_data.all_protocols():
                ports_data = host_data[proto]
                for port, port_data in ports_data.items():
                    results.append(PortInfo(
                        port=port,
                        protocol=proto,
                        state=port_data.get("state", "unknown"),
                        service=port_data.get("name", "unknown"),
                        version=port_data.get("version", ""),
                        product=port_data.get("product", ""),
                        extrainfo=port_data.get("extrainfo", ""),
                        cpe=port_data.get("cpe", ""),
                    ))

        return results

    def _process_results(self, ports: List[PortInfo], host: str) -> None:
        """Procesa resultados y genera hallazgos."""
        open_ports = [p for p in ports if p.state == "open"]

        for port_info in open_ports:
            severity = self._assess_port_severity(port_info)
            self.add_finding(
                category="open_port",
                title=f"Puerto {port_info.port}/{port_info.protocol} abierto: {port_info.service}",
                description=self._generate_port_description(port_info),
                severity=severity,
                evidence={
                    "port": port_info.port,
                    "protocol": port_info.protocol,
                    "service": port_info.service,
                    "version": port_info.version,
                    "product": port_info.product,
                    "extrainfo": port_info.extrainfo,
                    "cpe": port_info.cpe,
                },
                recommendation=self._get_port_recommendation(port_info),
            )

        # Hallazgo resumen si hay puertos abiertos
        if open_ports:
            self.add_finding(
                category="port_summary",
                title=f"Se detectaron {len(open_ports)} puertos abiertos en {host}",
                description=f"Puertos abiertos: {', '.join(f'{p.port}/{p.protocol} ({p.service})' for p in open_ports)}",
                severity=FindingSeverity.INFO,
                evidence={"open_ports_count": len(open_ports), "host": host},
                recommendation="Revisar cada puerto abierto y cerrar los que no sean necesarios.",
            )

    def _assess_port_severity(self, port: PortInfo) -> FindingSeverity:
        """Evalúa la severidad de un puerto abierto."""
        critical_ports = {21, 22, 23, 3306, 5432, 6379, 27017, 1433, 1521, 3389}
        high_ports = {135, 139, 445, 1433, 3306, 5432, 5900, 6379, 8080, 8443, 27017}
        medium_ports = {25, 53, 110, 111, 143, 993, 995, 1723, 3389, 5900}

        if port.port in critical_ports:
            return FindingSeverity.CRITICAL
        elif port.port in high_ports:
            return FindingSeverity.HIGH
        elif port.port in medium_ports:
            return FindingSeverity.MEDIUM
        else:
            return FindingSeverity.LOW

    def _generate_port_description(self, port: PortInfo) -> str:
        """Genera descripción detallada del puerto."""
        parts = [f"Servicio: {port.service}"]
        if port.product:
            parts.append(f"Producto: {port.product}")
        if port.version:
            parts.append(f"Versión: {port.version}")
        if port.extrainfo:
            parts.append(f"Info extra: {port.extrainfo}")
        return ". ".join(parts)

    def _get_port_recommendation(self, port: PortInfo) -> str:
        """Genera recomendación para un puerto abierto."""
        recommendations = {
            21: "Deshabilitar FTP si no se usa. Usar SFTP/FTPS en su lugar.",
            22: "Configurar autenticación por claves, deshabilitar root login, usar fail2ban.",
            23: "Deshabilitar Telnet inmediatamente. Usar SSH.",
            25: "Configurar relay restrictions. Considerar usar puerto 587 con TLS.",
            53: "Restringir consultas recursivas. Implementar DNSSEC.",
            80: "Redirigir a HTTPS. Implementar HSTS.",
            110: "Deshabilitar POP3 sin TLS. Usar puerto 995 (POP3S).",
            135: "Bloquear en firewall perimetral. Solo acceso interno.",
            139: "Deshabilitar NetBIOS si no se usa. Bloquear en firewall.",
            143: "Deshabilitar IMAP sin TLS. Usar puerto 993 (IMAPS).",
            443: "Verificar configuración TLS. Implementar HSTS y certificados válidos.",
            445: "Deshabilitar SMBv1. Bloquear en firewall perimetral.",
            3306: "¡CRÍTICO! MySQL expuesto públicamente. Bloquear acceso externo inmediatamente.",
            3389: "Usar VPN/RDP Gateway. Habilitar NLA. Cambiar puerto por defecto.",
            5432: "¡CRÍTICO! PostgreSQL expuesto públicamente. Bloquear acceso externo inmediatamente.",
            5900: "Deshabilitar VNC o usar solo sobre VPN/SSH tunnel.",
            6379: "¡CRÍTICO! Redis expuesto públicamente. Configurar bind 127.0.0.1 y password.",
            8080: "Verificar si es servidor de desarrollo. No exponer en producción.",
            8443: "Verificar configuración HTTPS alternativa.",
            27017: "¡CRÍTICO! MongoDB expuesto públicamente. Habilitar auth y bind local.",
        }
        return recommendations.get(port.port, "Evaluar si el servicio es necesario. Restringir acceso por firewall si es posible.")