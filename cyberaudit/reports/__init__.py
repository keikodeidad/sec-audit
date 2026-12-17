"""Generación de reportes para CyberAudit Pro."""

from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime
from dataclasses import dataclass

from cyberaudit.db.database import Finding, FindingSeverity, Technology, Page, Scan, ScoredResult
from cyberaudit.core.config import get_config


@dataclass
class ReportData:
    scan: Scan
    findings: List[Finding]
    technologies: List[Technology]
    pages: List[Page]
    scores: Optional[ScoredResult] = None


class ReportGenerator:
    """Generador de reportes en múltiples formatos."""

    def __init__(self):
        self.config = get_config()
        self.output_dir = Path(self.config.reports.output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_executive_report(self, data: ReportData) -> str:
        """Genera reporte ejecutivo (para gerencia)."""
        scan = data.scan
        findings = data.findings
        scores = data.scores

        # Contar por severidad
        counts = {s: 0 for s in FindingSeverity}
        for f in findings:
            counts[f.severity] += 1

        lines = [
            "═══════════════════════════════════════════════════════════",
            "       CYBERAUDIT PRO - REPORTE EJECUTIVO",
            "═══════════════════════════════════════════════════════════",
            "",
            f"Sitio Auditado: {scan.target_url}",
            f"Fecha: {scan.created_at.strftime('%Y-%m-%d %H:%M:%S') if scan.created_at else 'N/A'}",
            f"Duración: {scan.duration_seconds:.1f}s" if scan.duration_seconds else "Duración: N/A",
            "",
            "───────────────────────────────────────────────────────────",
            "SCORES GENERALES",
            "───────────────────────────────────────────────────────────",
            "",
        ]

        if scores:
            lines.extend([
                f"🔒 Security Score:    {scores.security_score}/100  [{self._bar(scores.security_score)}]",
                f"🐛 Quality Score:     {scores.quality_score}/100  [{self._bar(scores.quality_score)}]",
                f"🔧 Intelligence:      {scores.intelligence_score}/100  [{self._bar(scores.intelligence_score)}]",
                "",
            ])

        lines.extend([
            "───────────────────────────────────────────────────────────",
            "RESUMEN DE HALLAZGOS",
            "───────────────────────────────────────────────────────────",
            "",
        ])

        severity_icons = {
            FindingSeverity.CRITICAL: "🔴",
            FindingSeverity.HIGH: "🟠",
            FindingSeverity.MEDIUM: "🟡",
            FindingSeverity.LOW: "🔵",
            FindingSeverity.INFO: "🟢",
        }

        for sev in [FindingSeverity.CRITICAL, FindingSeverity.HIGH, FindingSeverity.MEDIUM, FindingSeverity.LOW, FindingSeverity.INFO]:
            count = counts[sev]
            if count > 0:
                lines.append(f"{severity_icons[sev]} {sev.value.upper()} ({count}):")
                for f in findings:
                    if f.severity == sev:
                        lines.append(f"   • {f.title}")
                lines.append("")

        lines.extend([
            "───────────────────────────────────────────────────────────",
            "RECOMENDACIONES PRIORITARIAS",
            "───────────────────────────────────────────────────────────",
            "",
        ])

        # Top 5 recomendaciones de hallazgos críticos/altos/medios
        priority_findings = [f for f in findings if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH, FindingSeverity.MEDIUM)]
        for i, f in enumerate(priority_findings[:5], 1):
            lines.append(f"{i}. {f.recommendation or f.title}")

        lines.extend([
            "",
            "═══════════════════════════════════════════════════════════",
        ])

        return "\n".join(lines)

    def generate_technical_report(self, data: ReportData) -> str:
        """Genera reporte técnico detallado (para desarrolladores/seguridad)."""
        scan = data.scan
        findings = data.findings
        technologies = data.technologies
        pages = data.pages

        lines = [
            "═══════════════════════════════════════════════════════════",
            "       CYBERAUDIT PRO - REPORTE TÉCNICO DETALLADO",
            "═══════════════════════════════════════════════════════════",
            "",
            f"Scan ID: {scan.id}",
            f"Target: {scan.target_url}",
            f"Status: {scan.status.value}",
            f"Started: {scan.started_at.isoformat() if scan.started_at else 'N/A'}",
            f"Completed: {scan.completed_at.isoformat() if scan.completed_at else 'N/A'}",
            f"Duration: {scan.duration_seconds:.1f}s" if scan.duration_seconds else "Duration: N/A",
            f"Modules: {', '.join(scan.modules_run)}",
            "",
            "───────────────────────────────────────────────────────────",
            "HALLAZGOS DETALLADOS",
            "───────────────────────────────────────────────────────────",
            "",
        ]

        for f in findings:
            lines.extend([
                f"[{f.severity.value.upper()}] {f.title}",
                f"  Module: {f.module}",
                f"  Category: {f.category}",
                f"  Description: {f.description}",
                f"  Recommendation: {f.recommendation}",
            ])
            if f.cvss_score:
                lines.append(f"  CVSS: {f.cvss_score}")
            if f.cwe_id:
                lines.append(f"  CWE: {f.cwe_id}")
            if f.evidence:
                lines.append(f"  Evidence: {f.evidence}")
            lines.append("")

        lines.extend([
            "───────────────────────────────────────────────────────────",
            "TECNOLOGÍAS DETECTADAS",
            "───────────────────────────────────────────────────────────",
            "",
        ])

        by_cat = {}
        for t in technologies:
            by_cat.setdefault(t.category, []).append(t)

        for cat, techs in sorted(by_cat.items()):
            lines.append(f"{cat.title()}:")
            for t in techs:
                ver = f" v{t.version}" if t.version else ""
                conf = f" (conf: {t.confidence:.0%})" if t.confidence < 1 else ""
                lines.append(f"  • {t.name}{ver}{conf}")
            lines.append("")

        if pages:
            lines.extend([
                "───────────────────────────────────────────────────────────",
                f"PÁGINAS RASTREADAS ({len(pages)})",
                "───────────────────────────────────────────────────────────",
                "",
            ])
            for p in pages[:50]:  # Limitar a 50
                lines.append(f"  [{p.status_code}] {p.url} ({p.load_time_ms}ms, depth={p.depth})")
            if len(pages) > 50:
                lines.append(f"  ... y {len(pages) - 50} páginas más")

        lines.append("")
        lines.append("═══════════════════════════════════════════════════════════")

        return "\n".join(lines)

    def _bar(self, score: int, width: int = 20) -> str:
        """Genera barra visual de score."""
        filled = int(score / 100 * width)
        return "█" * filled + "░" * (width - filled)

    def save_reports(self, data: ReportData, formats: List[str] = None) -> Dict[str, str]:
        """Guarda reportes en múltiples formatos."""
        if formats is None:
            formats = self.config.reports.formats

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"cyberaudit_{data.scan.id}_{timestamp}"
        saved = {}

        # Ejecutivo
        executive = self.generate_executive_report(data)
        if "txt" in formats or "html" in formats:
            txt_path = self.output_dir / f"{base_name}_executive.txt"
            txt_path.write_text(executive, encoding="utf-8")
            saved["executive_txt"] = str(txt_path)

        # Técnico
        technical = self.generate_technical_report(data)
        tech_path = self.output_dir / f"{base_name}_technical.txt"
        tech_path.write_text(technical, encoding="utf-8")
        saved["technical_txt"] = str(tech_path)

        # JSON
        if "json" in formats:
            import json
            json_data = {
                "scan": {
                    "id": data.scan.id,
                    "target_url": data.scan.target_url,
                    "status": data.scan.status.value,
                    "duration_seconds": data.scan.duration_seconds,
                    "modules_run": data.scan.modules_run,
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
                        "evidence": f.evidence,
                    }
                    for f in data.findings
                ],
                "technologies": [
                    {"name": t.name, "category": t.category, "version": t.version, "confidence": t.confidence}
                    for t in data.technologies
                ],
                "pages": [
                    {"url": p.url, "title": p.title, "status_code": p.status_code, "load_time_ms": p.load_time_ms}
                    for p in data.pages
                ],
                "scores": {
                    "security": data.scores.security_score if data.scores else 0,
                    "quality": data.scores.quality_score if data.scores else 0,
                    "intelligence": data.scores.intelligence_score if data.scores else 0,
                } if data.scores else None,
            }
            json_path = self.output_dir / f"{base_name}.json"
            json_path.write_text(json.dumps(json_data, indent=2), encoding="utf-8")
            saved["json"] = str(json_path)

        return saved


def generate_reports_for_scan(scan_id: int, formats: List[str] = None) -> Dict[str, str]:
    """Función de conveniencia para generar reportes de un escaneo."""
    from cyberaudit.db.database import get_database

    db = get_database()
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")

    findings = db.get_findings(scan_id)
    technologies = db.get_technologies(scan_id)
    pages = db.get_pages(scan_id)
    scores = db.get_scores(scan_id)

    data = ReportData(
        scan=scan,
        findings=findings,
        technologies=technologies,
        pages=pages,
        scores=scores,
    )

    generator = ReportGenerator()
    return generator.save_reports(data, formats)