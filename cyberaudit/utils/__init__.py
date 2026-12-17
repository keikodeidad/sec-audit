"""Utilidades comunes para CyberAudit Pro."""

import re
import hashlib
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse, urljoin, parse_qs
from datetime import datetime


def normalize_url(url: str) -> str:
    """Normaliza una URL."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/' }"


def extract_domain(url: str) -> str:
    """Extrae el dominio de una URL."""
    return urlparse(url).netloc


def is_same_domain(url1: str, url2: str) -> bool:
    """Verifica si dos URLs pertenecen al mismo dominio."""
    return extract_domain(url1) == extract_domain(url2)


def extract_urls_from_html(html: str, base_url: str) -> List[str]:
    """Extrae URLs de HTML (básico, usar BeautifulSoup para completo)."""
    # Regex simple para href/src
    patterns = [
        r'href\s*=\s*["\']([^"\']+)["\']',
        r'src\s*=\s*["\']([^"\']+)["\']',
    ]
    urls = []
    for pattern in patterns:
        matches = re.findall(pattern, html, re.IGNORECASE)
        for match in matches:
            if match.startswith(("http://", "https://", "/", "./")):
                urls.append(urljoin(base_url, match))
    return list(set(urls))


def parse_query_params(url: str) -> Dict[str, List[str]]:
    """Parsea parámetros de query string."""
    parsed = urlparse(url)
    return parse_qs(parsed.query)


def generate_hash(data: str, algorithm: str = "md5") -> str:
    """Genera hash de datos."""
    if algorithm == "md5":
        return hashlib.md5(data.encode()).hexdigest()
    elif algorithm == "sha256":
        return hashlib.sha256(data.encode()).hexdigest()
    elif algorithm == "sha1":
        return hashlib.sha1(data.encode()).hexdigest()
    else:
        raise ValueError(f"Algoritmo no soportado: {algorithm}")


def sanitize_filename(filename: str, max_length: int = 255) -> str:
    """Sanitiza nombre de archivo."""
    # Remover caracteres inválidos
    filename = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', filename)
    # Truncar
    if len(filename) > max_length:
        name, ext = filename.rsplit('.', 1) if '.' in filename else (filename, '')
        filename = name[:max_length - len(ext) - 1] + ('.' + ext if ext else '')
    return filename


def format_duration(seconds: float) -> str:
    """Formatea duración en formato legible."""
    if seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        return f"{seconds/60:.1f}m"
    else:
        return f"{seconds/3600:.1f}h"


def format_bytes(bytes_val: int) -> str:
    """Formatea bytes en formato legible."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_val < 1024:
            return f"{bytes_val:.1f} {unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f} PB"


def calculate_risk_score(findings: List[Dict], weights: Dict[str, int] = None) -> int:
    """Calcula score de riesgo basado en hallazgos."""
    if weights is None:
        weights = {
            "critical": 20,
            "high": 15,
            "medium": 10,
            "low": 5,
            "info": 1,
        }

    score = 100
    for finding in findings:
        severity = finding.get("severity", "info").lower()
        score -= weights.get(severity, 0)

    return max(0, min(100, score))


def extract_emails(text: str) -> List[str]:
    """Extrae emails de texto."""
    pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    return list(set(re.findall(pattern, text)))


def extract_ips(text: str) -> List[str]:
    """Extrae direcciones IP de texto."""
    pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    ips = re.findall(pattern, text)
    # Filtrar IPs válidas
    valid = []
    for ip in ips:
        parts = ip.split('.')
        if all(0 <= int(p) <= 255 for p in parts):
            valid.append(ip)
    return list(set(valid))


def extract_subdomains(text: str, domain: str) -> List[str]:
    """Extrae subdominios de un dominio dado."""
    escaped = re.escape(domain)
    pattern = rf'\b[a-zA-Z0-9.-]+\.{escaped}\b'
    matches = re.findall(pattern, text, re.IGNORECASE)
    return list(set(m.lower() for m in matches))


class RateLimiter:
    """Rate limiter simple basado en token bucket."""

    def __init__(self, rate: float, burst: int = 1):
        self.rate = rate  # requests per second
        self.burst = burst
        self.tokens = burst
        self.last_update = datetime.now()

    async def acquire(self):
        """Adquiere un token (espera si es necesario)."""
        import asyncio
        while True:
            now = datetime.now()
            elapsed = (now - self.last_update).total_seconds()
            self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
            self.last_update = now

            if self.tokens >= 1:
                self.tokens -= 1
                return

            await asyncio.sleep(0.1)


def validate_url(url: str) -> bool:
    """Valida si una URL es válida."""
    try:
        result = urlparse(url)
        return all([result.scheme in ('http', 'https'), result.netloc])
    except Exception:
        return False


def get_file_extension(url: str) -> str:
    """Obtiene extensión de archivo de URL."""
    parsed = urlparse(url)
    path = parsed.path
    if '.' in path:
        return path.split('.')[-1].lower()
    return ''


def is_static_resource(url: str) -> bool:
    """Verifica si URL es recurso estático."""
    static_extensions = {
        'css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico',
        'woff', 'woff2', 'ttf', 'eot', 'otf',
        'pdf', 'zip', 'tar', 'gz', 'rar',
        'mp4', 'webm', 'ogg', 'mp3', 'wav',
        'xml', 'json', 'txt', 'csv',
    }
    ext = get_file_extension(url)
    return ext in static_extensions