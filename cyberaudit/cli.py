"""Interfaz de línea de comandos (CLI) para CyberAudit Pro."""

import asyncio
import sys
from pathlib import Path
from typing import Optional, List

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.text import Text
from rich import print as rprint

from cyberaudit.core.config import load_config, get_config
from cyberaudit.core.logging import setup_logging, get_logger
from cyberaudit.core.orchestrator import run_audit, run_audit_sync, SECURITY_MODULE_ORDER, QUALITY_MODULE_ORDER, INTELLIGENCE_MODULE_ORDER
from cyberaudit.db.database import get_database, ScanStatus, FindingSeverity

app = typer.Typer(
    name="cyberaudit",
    help="🛡️ CyberAudit Pro - Plataforma Integral de Auditoría Web",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()
logger = get_logger("cli")


def version_callback(value: bool):
    if value:
        from cyberaudit.core.config import get_config
        config = get_config()
        rprint(f"[bold cyan]CyberAudit Pro[/bold cyan] v{config.app.version}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    config: str = typer.Option("config.yaml", "--config", "-c", help="Archivo de configuración"),
    local_config: str = typer.Option("config.local.yaml", "--local-config", "-l", help="Archivo de configuración local"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Modo verboso"),
    version: bool = typer.Option(False, "--version", "-V", callback=version_callback, help="Mostrar versión"),
):
    """CyberAudit Pro - Auditoría web integral (Security + Quality + Intelligence)."""
    # Cargar configuración
    try:
        load_config(config, local_config)
    except FileNotFoundError as e:
        rprint(f"[red]Error:[/red] {e}")
        raise typer.Exit(1)

    # Configurar logging
    cfg = get_config()
    if verbose:
        cfg.logging.level = "DEBUG"
    setup_logging(cfg.logging)

    # Asegurar directorios
    for path in [cfg.paths.data_dir, cfg.paths.logs_dir, cfg.paths.reports_dir, cfg.paths.screenshots_dir]:
        Path(path).mkdir(parents=True, exist_ok=True)

    ctx.ensure_object(dict)
    ctx.obj["config"] = cfg


@app.command()
def scan(
    target: str = typer.Argument(..., help="URL objetivo a auditar (ej: https://ejemplo.com)"),
    modules: Optional[str] = typer.Option(None, "--modules", "-m", help="Módulos a ejecutar (coma-separados). Default: security + quality"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Archivo de salida para reporte (JSON)"),
    no_color: bool = typer.Option(False, "--no-color", help="Deshabilitar colores en salida"),
):
    """Ejecuta auditoría completa (Security + Quality) en el objetivo especificado."""
    if no_color:
        console.no_color = True

    # Validar URL
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    # Determinar módulos
    if modules:
        module_list = [m.strip() for m in modules.split(",")]
    else:
        module_list = SECURITY_MODULE_ORDER + QUALITY_MODULE_ORDER + INTELLIGENCE_MODULE_ORDER

    rprint(Panel.fit(
        f"[bold cyan]CyberAudit Pro - Full Audit[/bold cyan]\n"
        f"Target: [yellow]{target}[/yellow]\n"
        f"Módulos: [green]{', '.join(module_list)}[/green]",
        border_style="cyan"
    ))

    # Ejecutar con barra de progreso
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Ejecutando auditoría...", total=len(module_list))

        def update_progress(module_name: str):
            progress.update(task, advance=1, description=f"Ejecutando {module_name}...")

        # Ejecutar auditoría
        try:
            scan_id = run_audit_sync(target, module_list)
        except Exception as e:
            rprint(f"[red]Error durante auditoría:[/red] {e}")
            raise typer.Exit(1)

    # Mostrar resultados
    _show_scan_results(scan_id, output)


@app.command()
def list_scans(
    limit: int = typer.Option(20, "--limit", "-n", help="Número máximo de escaneos a mostrar"),
    status: Optional[str] = typer.Option(None, "--status", "-s", help="Filtrar por estado (pending, running, completed, failed, cancelled)"),
):
    """Lista escaneos realizados."""
    db = get_database()

    scan_status = ScanStatus(status) if status else None
    scans = db.get_scans(limit=limit, status=scan_status)

    if not scans:
        rprint("[yellow]No hay escaneos registrados.[/yellow]")
        return

    table = Table(title="Escaneos Realizados", show_header=True, header_style="bold cyan")
    table.add_column("ID", style="dim", width=6)
    table.add_column("Target", style="yellow")
    table.add_column("Estado", width=12)
    table.add_column("Módulos", width=30)
    table.add_column("Fecha", width=20)
    table.add_column("Duración", width=10)

    for scan in scans:
        status_color = {
            ScanStatus.COMPLETED: "green",
            ScanStatus.FAILED: "red",
            ScanStatus.RUNNING: "yellow",
            ScanStatus.PENDING: "blue",
            ScanStatus.CANCELLED: "dim",
        }.get(scan.status, "white")

        modules_str = ", ".join(scan.modules_run) if scan.modules_run else "N/A"
        if len(modules_str) > 28:
            modules_str = modules_str[:25] + "..."

        table.add_row(
            str(scan.id),
            scan.target_url[:50] + ("..." if len(scan.target_url) > 50 else ""),
            f"[{status_color}]{scan.status.value}[/{status_color}]",
            modules_str,
            scan.created_at.strftime("%Y-%m-%d %H:%M") if scan.created_at else "N/A",
            f"{scan.duration_seconds:.1f}s" if scan.duration_seconds else "N/A",
        )

    console.print(table)


@app.command()
def show(
    scan_id: int = typer.Argument(..., help="ID del escaneo a mostrar"),
    severity: Optional[str] = typer.Option(None, "--severity", help="Filtrar por severidad (critical, high, medium, low, info)"),
    format: str = typer.Option("table", "--format", "-f", help="Formato de salida (table, json)"),
):
    """Muestra detalles de un escaneo específico."""
    db = get_database()
    scan = db.get_scan(scan_id)

    if not scan:
        rprint(f"[red]Escaneo {scan_id} no encontrado.[/red]")
        raise typer.Exit(1)

    findings = db.get_findings(scan_id)
    technologies = db.get_technologies(scan_id)
    scores = db.get_scores(scan_id)

    # Filtrar por severidad
    if severity:
        try:
            sev = FindingSeverity(severity.lower())
            findings = [f for f in findings if f.severity == sev]
        except ValueError:
            rprint(f"[red]Severidad inválida: {severity}[/red]")
            raise typer.Exit(1)

    if format == "json":
        import json
        output = {
            "scan": {
                "id": scan.id,
                "target_url": scan.target_url,
                "status": scan.status.value,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "duration_seconds": scan.duration_seconds,
                "modules_run": scan.modules_run,
            },
            "findings": [
                {
                    "id": f.id,
                    "module": f.module,
                    "category": f.category,
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value,
                    "recommendation": f.recommendation,
                    "cvss_score": f.cvss_score,
                    "cwe_id": f.cwe_id,
                }
                for f in findings
            ],
            "technologies": [
                {"name": t.name, "category": t.category, "version": t.version, "confidence": t.confidence}
                for t in technologies
            ],
            "scores": {
                "security": scores.security_score if scores else 0,
                "quality": scores.quality_score if scores else 0,
                "intelligence": scores.intelligence_score if scores else 0,
            } if scores else None,
        }
        rprint(json.dumps(output, indent=2))
        return

    # Formato tabla (default)
    _show_scan_details(scan, findings, technologies, scores)


@app.command()
def stats():
    """Muestra estadísticas generales."""
    db = get_database()
    stats = db.get_stats()

    rprint(Panel.fit(
        f"[bold]Total escaneos:[/bold] {stats['total_scans']}\n"
        f"[bold green]Completados:[/bold green] {stats['completed_scans']}\n"
        f"[bold red]Hallazgos críticos:[/bold red] {stats['critical_findings']}\n"
        f"[bold orange]Hallazgos altos:[/bold orange] {stats['high_findings']}\n"
        f"[bold cyan]Score seguridad promedio:[/bold cyan] {stats['avg_security_score']}\n"
        f"[bold cyan]Score calidad promedio:[/bold cyan] {stats['avg_quality_score']}\n"
        f"[bold cyan]Score inteligencia promedio:[/bold cyan] {stats['avg_intelligence_score']}",
        title="[bold cyan]Estadísticas CyberAudit Pro[/bold cyan]",
        border_style="cyan"
    ))


@app.command()
def dashboard(
    host: str = typer.Option("0.0.0.0", "--host", help="Host para el dashboard"),
    port: int = typer.Option(8501, "--port", "-p", help="Puerto para el dashboard"),
):
    """Inicia el dashboard visual (Streamlit)."""
    import sys
    import subprocess

    # Resolver ruta del dashboard compatible con PyInstaller
    if getattr(sys, 'frozen', False):
        # Ejecutando en PyInstaller bundle
        base_path = Path(sys._MEIPASS) / "cyberaudit"
    else:
        # Ejecutando desde fuente
        base_path = Path(__file__).parent
    
    dashboard_path = base_path / "dashboard" / "app.py"
    
    if not dashboard_path.exists():
        rprint("[red]Dashboard no encontrado. Ejecuta primero la instalación completa.[/red]")
        raise typer.Exit(1)

    rprint(f"[cyan]Iniciando dashboard en http://{host}:{port}[/cyan]")
    try:
        # Usar streamlit como módulo (funciona tanto en fuente como en exe)
        cmd = [sys.executable, "-m", "streamlit", "run", str(dashboard_path),
               "--server.address", host,
               "--server.port", str(port),
               "--server.headless", "true"]
        
        # En PyInstaller, sys.executable es el .exe mismo, no python
        # Intentar detectar python real
        if getattr(sys, 'frozen', False):
            # Buscar python en PATH
            import shutil
            python_exe = shutil.which("python") or shutil.which("python3")
            if python_exe:
                cmd[0] = python_exe
        
        subprocess.run(cmd)
    except KeyboardInterrupt:
        rprint("\n[yellow]Dashboard detenido.[/yellow]")
    except FileNotFoundError:
        rprint("[red]Streamlit no instalado. Ejecuta: pip install streamlit[/red]")
        raise typer.Exit(1)


@app.command()
def init():
    """Inicializa proyecto (crea directorios, config.local.yaml, etc.)."""
    cfg = get_config()

    # Crear directorios
    dirs = [
        cfg.paths.data_dir,
        cfg.paths.logs_dir,
        cfg.paths.reports_dir,
        cfg.paths.screenshots_dir,
        cfg.paths.exports_dir,
        cfg.paths.signatures_dir,
    ]

    for d in dirs:
        Path(d).mkdir(parents=True, exist_ok=True)
        rprint(f"[green]✓[/green] Directorio creado: {d}")

    # Crear config.local.yaml si no existe
    local_config = Path("config.local.yaml")
    if not local_config.exists():
        local_config.write_text("""# Configuración local (sobrescribe config.yaml)
# No commitear este archivo - contiene configuraciones sensibles

# app:
#   debug: true

# database:
#   path: "data/cyberaudit.db"

# logging:
#   level: "DEBUG"
""")
        rprint(f"[green]✓[/green] Archivo creado: {local_config}")
    else:
        rprint(f"[dim]Archivo ya existe: {local_config}[/dim]")

    rprint("\n[bold green]¡Proyecto inicializado![/bold green]")
    rprint("Próximos pasos:")
    rprint("  1. Edita config.local.yaml si necesitas ajustes")
    rprint("  2. Ejecuta: [cyan]cyberaudit scan https://ejemplo.com[/cyan]")
    rprint("  3. O inicia dashboard: [cyan]cyberaudit dashboard[/cyan]")


def _show_scan_results(scan_id: int, output_file: Optional[str] = None) -> None:
    """Muestra resultados de un escaneo."""
    db = get_database()
    scan = db.get_scan(scan_id)
    findings = db.get_findings(scan_id)
    technologies = db.get_technologies(scan_id)
    scores = db.get_scores(scan_id)

    _show_scan_details(scan, findings, technologies, scores)

    # Exportar JSON si se solicita
    if output_file:
        import json
        data = {
            "scan": {
                "id": scan.id,
                "target_url": scan.target_url,
                "status": scan.status.value,
                "duration_seconds": scan.duration_seconds,
                "modules_run": scan.modules_run,
            },
            "findings": [
                {
                    "id": f.id,
                    "module": f.module,
                    "category": f.category,
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value,
                    "recommendation": f.recommendation,
                    "cvss_score": f.cvss_score,
                    "cwe_id": f.cwe_id,
                }
                for f in findings
            ],
            "technologies": [
                {"name": t.name, "category": t.category, "version": t.version, "confidence": t.confidence}
                for t in technologies
            ],
            "scores": {
                "security": scores.security_score if scores else 0,
                "quality": scores.quality_score if scores else 0,
                "intelligence": scores.intelligence_score if scores else 0,
            } if scores else None,
        }
        Path(output_file).write_text(json.dumps(data, indent=2))
        rprint(f"\n[green]Reporte guardado en:[/green] {output_file}")


def _show_scan_details(scan, findings, technologies, scores) -> None:
    """Muestra detalles formateados de un escaneo."""
    # Header
    status_colors = {
        "completed": "green",
        "failed": "red",
        "running": "yellow",
        "pending": "blue",
        "cancelled": "dim",
    }
    status_color = status_colors.get(scan.status.value, "white")

    rprint(Panel.fit(
        f"[bold]Target:[/bold] {scan.target_url}\n"
        f"[bold]Estado:[/bold] [{status_color}]{scan.status.value.upper()}[/{status_color}]\n"
        f"[bold]Duración:[/bold] {scan.duration_seconds:.1f}s" if scan.duration_seconds else "[bold]Duración:[/bold] N/A\n"
        f"[bold]Módulos:[/bold] {', '.join(scan.modules_run)}",
        title=f"[bold cyan]Escaneo #{scan.id}[/bold cyan]",
        border_style="cyan"
    ))

    # Scores
    if scores:
        score_table = Table(title="Scores", show_header=True, header_style="bold cyan")
        score_table.add_column("Dimensión", style="bold")
        score_table.add_column("Score", justify="center")
        score_table.add_column("Barra", width=30)

        for name, score, color in [
            ("🔒 Security", scores.security_score, "red" if scores.security_score < 50 else "yellow" if scores.security_score < 75 else "green"),
            ("🐛 Quality", scores.quality_score, "red" if scores.quality_score < 50 else "yellow" if scores.quality_score < 75 else "green"),
            ("🔧 Intelligence", scores.intelligence_score, "red" if scores.intelligence_score < 30 else "yellow" if scores.intelligence_score < 70 else "green"),
        ]:
            bar = "█" * (score // 5) + "░" * (20 - score // 5)
            score_table.add_row(name, f"[{color}]{score}/100[/{color}]", f"[{color}]{bar}[/{color}]")

        console.print(score_table)

    # Hallazgos por severidad
    if findings:
        severity_order = [FindingSeverity.CRITICAL, FindingSeverity.HIGH, FindingSeverity.MEDIUM, FindingSeverity.LOW, FindingSeverity.INFO]
        severity_colors = {
            FindingSeverity.CRITICAL: "bold red",
            FindingSeverity.HIGH: "red",
            FindingSeverity.MEDIUM: "yellow",
            FindingSeverity.LOW: "blue",
            FindingSeverity.INFO: "dim",
        }

        for sev in severity_order:
            sev_findings = [f for f in findings if f.severity == sev]
            if not sev_findings:
                continue

            rprint(f"\n[{severity_colors[sev]}]{sev.value.upper()} ({len(sev_findings)})[/{severity_colors[sev]}]")

            for f in sev_findings[:10]:  # Limitar a 10 por severidad
                rprint(f"  • [{severity_colors[sev]}]{f.title}[/{severity_colors[sev]}] ({f.module})")
                if f.description:
                    rprint(f"    {f.description[:100]}{'...' if len(f.description) > 100 else ''}")

            if len(sev_findings) > 10:
                rprint(f"  [dim]... y {len(sev_findings) - 10} más[/dim]")

    # Tecnologías
    if technologies:
        rprint(f"\n[bold cyan]Tecnologías detectadas ({len(technologies)}):[/bold cyan]")
        tech_by_cat = {}
        for t in technologies:
            tech_by_cat.setdefault(t.category, []).append(t)

        for cat, techs in tech_by_cat.items():
            versions = ', '.join(f'{t.name} {t.version or ""}' for t in techs)
            rprint(f"  [bold]{cat.title()}:[/bold] {versions}")


if __name__ == "__main__":
    app()