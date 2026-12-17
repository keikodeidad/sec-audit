# 🛡️ CyberAudit Pro

> **Plataforma Integral de Auditoría y Seguridad Web**  
> *Security Testing + Quality Assurance + Intelligence Gathering + Visual Dashboard*  
> *Todo en una sola herramienta, 100% gratuita y de código abierto*

---

## 📋 Resumen

**CyberAudit Pro** es una plataforma de auditoría web todo-en-uno diseñada para analizar cualquier sitio web desde múltiples perspectivas críticas:

1. **🔒 Security Testing**: Escaneo de puertos, detección de vulnerabilidades, análisis SSL/TLS, verificación de headers de seguridad
2. **🐛 Quality Testing**: Crawling recursivo, detección de bugs funcionales, validación de formularios, enlaces rotos
3. **🔧 Intelligence Gathering**: Perfilado tecnológico, scraping masivo de datos, monitoreo de cambios
4. **📊 Visual Dashboard**: Tablero interactivo con métricas, gráficos, reportes profesionales

---

## 🚀 Instalación Rápida

### Prerrequisitos
- **Python 3.10+**
- **nmap** (para escaneo de puertos): `winget install nmap` (Windows) / `apt install nmap` (Linux) / `brew install nmap` (macOS)
- **Playwright browsers**: Se instalan automáticamente

### Instalación

```bash
# Clonar repositorio
git clone https://github.com/tu-usuario/cyberaudit-pro.git
cd cyberaudit-pro

# Crear entorno virtual
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows

# Instalar dependencias
pip install -e .

# Instalar navegadores Playwright
playwright install chromium

# Inicializar proyecto
python -m cyberaudit.cli init
```

---

## 💻 Uso

### CLI - Auditoría de Seguridad

```bash
# Auditoría completa (todos los módulos de security)
python -m cyberaudit.cli scan https://ejemplo.com

# Solo módulos específicos
python -m cyberaudit.cli scan https://ejemplo.com -m port_scanner,ssl_checker

# Guardar reporte JSON
python -m cyberaudit.cli scan https://ejemplo.com -o reporte.json

# Ver escaneos previos
python -m cyberaudit.cli list-scans

# Ver detalles de un escaneo
python -m cyberaudit.cli show 1

# Ver estadísticas
python -m cyberaudit.cli stats
```

### Dashboard Visual (Streamlit)

```bash
# Iniciar dashboard
python -m cyberaudit.cli dashboard

# O directamente con streamlit
streamlit run cyberaudit/dashboard/app.py
```

En el Dashboard puedes iniciar un escaneo de un sitio propio o autorizado. La interfaz ofrece
comprobación de cabeceras, TLS y tecnologías; no inicia pruebas de vulnerabilidades, escaneo de
puertos ni envíos de formularios.

---

## ⚙️ Configuración

Copiar `config.yaml` a `config.local.yaml` y personalizar:

```yaml
# config.local.yaml
app:
  debug: true

security:
  port_scanner:
    default_ports: "top1000"  # common, top100, top1000, all
    nmap_timing_template: 4

  vulnerability_scanner:
    check_sql_injection: true
    check_xss_reflected: true

logging:
  level: "DEBUG"
```

---

## 📁 Estructura del Proyecto

```
cyberaudit-pro/
├── cyberaudit/
│   ├── core/           # Config, logging, database, orchestration
│   ├── modules/
│   │   ├── security/   # Port scanner, vuln scanner, SSL, headers
│   │   ├── quality/    # Crawler, bug hunter, link checker, forms
│   │   └── intelligence/ # Tech detector, scraper, monitor
│   ├── dashboard/      # Streamlit UI
│   ├── reports/        # Generación de reportes
│   └── cli.py          # Interfaz de línea de comandos
├── config.yaml         # Configuración principal
├── config.local.yaml   # Configuración local (no versionar)
├── pyproject.toml      # Dependencias y metadatos
└── README.md
```

---

## 🔐 Módulos de Seguridad (v1.0)

| Módulo | Descripción |
|--------|-------------|
| **Port Scanner** | Escaneo TCP/UDP con nmap, detección de servicios y versiones |
| **Vulnerability Scanner** | SQLi, XSS reflejado, archivos sensibles, directory listing |
| **SSL Checker** | Certificado, cadena de confianza, expiración, TLS version, cifrados |
| **Headers Analyzer** | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COEP, COOP, CORP |

---

## 📊 Scoring

- **Security Score (0-100)**: Penaliza puertos abiertos, vulnerabilidades, SSL débil, headers faltantes
- **Quality Score (0-100)**: Penaliza enlaces rotos, errores JS, formularios fallidos, carga lenta
- **Intelligence Score (0-100)**: Bonifica tecnologías detectadas, datos extraídos, sitios monitoreados

---

## 🛡️ Ética y Legal

> **⚠️ IMPORTANTE**: Esta herramienta está diseñada exclusivamente para auditoría legítima de sistemas propios o con autorización explícita.

- ✅ Solo auditar sitios propios o con permiso escrito
- ✅ Respetar `robots.txt` siempre
- ✅ Implementar rate limiting (configurado por defecto)
- ✅ No almacenar datos sensibles de terceros
- ❌ NO escanear sin autorización
- ❌ NO realizar DoS
- ❌ NO explotar vulnerabilidades

---

## 🤝 Contribuir

1. Fork del repo
2. Crear rama: `git checkout -b feature/nueva-funcionalidad`
3. Commit: `git commit -am 'Agregar nueva funcionalidad'`
4. Push: `git push origin feature/nueva-funcionalidad`
5. Pull Request

---

## 📄 Licencia

MIT License - Ver [LICENSE](LICENSE) para detalles.

---

## 🙏 Agradecimientos

- [nmap](https://nmap.org/) - Network exploration
- [Playwright](https://playwright.dev/) - Browser automation
- [Streamlit](https://streamlit.io/) - Data apps
- [Rich](https://rich.readthedocs.io/) - Beautiful terminal
- [cryptography](https://cryptography.io/) - SSL/TLS analysis