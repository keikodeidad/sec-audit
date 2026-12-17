"""Dashboard visual de CyberAudit Pro usando Streamlit - Version Unificada."""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime, timedelta
from pathlib import Path
import sys
import json
from urllib.parse import urlsplit, urlunsplit

# Agregar path del proyecto
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from cyberaudit.core.config import get_config, load_config
from cyberaudit.core.orchestrator import run_audit_sync
from cyberaudit.db.database import get_database, ScanStatus, FindingSeverity

# Configuración de página
st.set_page_config(
    page_title="CyberAudit Pro Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Cargar configuración
try:
    load_config("config.yaml", "config.local.yaml")
except FileNotFoundError:
    st.error("Archivo config.yaml no encontrado. Ejecuta `python -m cyberaudit.cli init` primero.")
    st.stop()

config = get_config()
db = get_database()

# Estilos CSS personalizados - SIN EMOJIS, iconos texto simples
st.markdown("""
<style>
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 1rem;
        border-radius: 10px;
        color: white;
        text-align: center;
    }
    .metric-value {
        font-size: 2.5rem;
        font-weight: bold;
    }
    .metric-label {
        font-size: 1rem;
        opacity: 0.9;
    }
    .severity-critical { color: #ff4444; font-weight: bold; }
    .severity-high { color: #ff8800; font-weight: bold; }
    .severity-medium { color: #ffcc00; font-weight: bold; }
    .severity-low { color: #4488ff; font-weight: bold; }
    .severity-info { color: #888888; }
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    .stTabs [data-baseweb="tab"] {
        height: 50px;
        padding: 0 24px;
        background-color: #f0f2f6;
        border-radius: 8px 8px 0 0;
        font-weight: 600;
    }
    .stTabs [aria-selected="true"] {
        background-color: #667eea;
        color: white;
    }
    .finding-row-critical { background-color: #fff0f0; border-left: 4px solid #ff4444; }
    .finding-row-high { background-color: #fff8f0; border-left: 4px solid #ff8800; }
    .finding-row-medium { background-color: #fffef0; border-left: 4px solid #ffcc00; }
    .finding-row-low { background-color: #f0f8ff; border-left: 4px solid #4488ff; }
    .finding-row-info { background-color: #f8f8f8; border-left: 4px solid #888888; }
    .tech-badge {
        display: inline-block;
        background: #e8f0fe;
        color: #1a73e8;
        padding: 4px 12px;
        border-radius: 16px;
        margin: 2px;
        font-size: 0.85rem;
        font-weight: 500;
    }
    .tech-badge-server { background: #f0f4c3; color: #827717; }
    .tech-badge-cms { background: #e8f5e9; color: #2e7d32; }
    .tech-badge-framework { background: #f3e5f5; color: #7b1fa2; }
    .tech-badge-cdn { background: #e0f2f1; color: #00695c; }
    .tech-badge-analytics { background: #fff3e0; color: #e65100; }
    .tech-badge-language { background: #fce4ec; color: #c2185b; }
    .tech-badge-javascript { background: #fff8e1; color: #f57f17; }
    .tech-badge-security { background: #ffebee; color: #c62828; }
    .tech-badge-build { background: #e8eaf6; color: #3f51b5; }
    .tech-badge-database { background: #e0f2f1; color: #00695c; }
</style>
""", unsafe_allow_html=True)


@st.cache_data(ttl=30)
def get_scans_data():
    scans = db.get_scans(limit=100)
    return scans


@st.cache_data(ttl=30)
def get_scan_details(scan_id: int):
    scan = db.get_scan(scan_id)
    findings = db.get_findings(scan_id)
    technologies = db.get_technologies(scan_id)
    scores = db.get_scores(scan_id)
    pages = db.get_pages(scan_id)
    return scan, findings, technologies, scores, pages


@st.cache_data(ttl=30)
def get_stats():
    return db.get_stats()


def normalize_scan_target(value: str) -> str:
    target = value.strip()
    if not target:
        raise ValueError("Ingresa la URL del sitio.")
    if "://" not in target:
        target = f"https://{target}"

    parsed = urlsplit(target)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Usa una URL válida que comience con http:// o https://.")
    if parsed.username or parsed.password:
        raise ValueError("No incluyas credenciales en la URL.")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("La URL contiene un puerto inválido.") from exc

    return urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, ""))


def render_header():
    col1, col2, col3 = st.columns([3, 1, 1])
    with col1:
        st.title("CyberAudit Pro Dashboard")
        st.caption("Plataforma Integral de Auditoria Web - Security | Quality | Intelligence")
    with col2:
        if st.button("Actualizar", use_container_width=True):
            st.cache_data.clear()
            st.rerun()
    with col3:
        stats = get_stats()
        st.metric("Total Escaneos", stats["total_scans"])


def render_score_gauge(title: str, score: int, color: str):
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        domain={'x': [0, 1], 'y': [0, 1]},
        title={'text': title, 'font': {'size': 18}},
        gauge={
            'axis': {'range': [None, 100], 'tickwidth': 1},
            'bar': {'color': color},
            'bgcolor': "white",
            'borderwidth': 2,
            'bordercolor': "gray",
            'steps': [
                {'range': [0, 50], 'color': '#ffebee'},
                {'range': [50, 75], 'color': '#fff3e0'},
                {'range': [75, 100], 'color': '#e8f5e9'},
            ],
            'threshold': {
                'line': {'color': "red", 'width': 4},
                'thickness': 0.75,
                'value': 90
            }
        }
    ))
    fig.update_layout(height=180, margin=dict(l=20, r=20, t=40, b=20))
    st.plotly_chart(fig, use_container_width=True)


def get_severity_class(severity: str) -> str:
    return f"finding-row-{severity}"


def get_tech_badge_class(category: str) -> str:
    mapping = {
        "server": "tech-badge-server",
        "cms": "tech-badge-cms",
        "framework": "tech-badge-framework",
        "cdn": "tech-badge-cdn",
        "analytics": "tech-badge-analytics",
        "language": "tech-badge-language",
        "javascript": "tech-badge-javascript",
        "security": "tech-badge-security",
        "build_tool": "tech-badge-build",
        "database": "tech-badge-database",
    }
    return mapping.get(category, "tech-badge")


# ============================================================
# TAB 1: DASHBOARD (Vista Ejecutiva)
# ============================================================
def render_tab_dashboard():
    st.subheader("Dashboard General")

    if "dashboard_scan_notice" in st.session_state:
        scan_notice = st.session_state["dashboard_scan_notice"]
        st.success(
            f"Escaneo #{scan_notice} completado. "
            "Ya aparece en los escaneos recientes."
        )
        if st.button("Cerrar aviso", key="dismiss_dashboard_scan_notice"):
            del st.session_state["dashboard_scan_notice"]
            st.rerun()

    st.markdown("### Escanear un sitio autorizado")
    st.caption(
        "Ejecuta comprobaciones web de bajo impacto. No incluye pruebas de vulnerabilidades, "
        "escaneo de puertos ni envío de formularios."
    )
    module_labels = {
        "Cabeceras de seguridad": "headers_analyzer",
        "Certificado y TLS": "ssl_checker",
        "Tecnologías detectadas": "tech_detector",
    }
    with st.form("dashboard_scan_form"):
        target_input = st.text_input("URL del sitio", placeholder="https://midominio.com")
        selected_labels = st.multiselect(
            "Comprobaciones",
            options=list(module_labels),
            default=list(module_labels),
        )
        authorized = st.checkbox("Confirmo que soy propietario del sitio o tengo autorización para analizarlo.")
        submitted = st.form_submit_button("Iniciar escaneo", type="primary")

    if submitted:
        if not authorized:
            st.error("Confirma que tienes autorización antes de iniciar el escaneo.")
        elif not selected_labels:
            st.error("Selecciona al menos una comprobación.")
        else:
            try:
                target_url = normalize_scan_target(target_input)
            except ValueError as exc:
                st.error(str(exc))
            else:
                with st.spinner(f"Analizando {target_url}..."):
                    scan_id = run_audit_sync(
                        target_url,
                        modules=[module_labels[label] for label in selected_labels],
                    )
                st.session_state["dashboard_scan_notice"] = scan_id
                st.cache_data.clear()
                st.rerun()

    st.divider()
    
    # Métricas principales
    stats = get_stats()
    scans = get_scans_data()
    
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        st.metric("Security Score", f"{stats['avg_security_score']:.1f}")
    with col2:
        st.metric("Quality Score", f"{stats['avg_quality_score']:.1f}")
    with col3:
        st.metric("Intelligence Score", f"{stats['avg_intelligence_score']:.1f}")
    with col4:
        st.metric("Criticos", stats["critical_findings"], delta_color="inverse")
    with col5:
        st.metric("Altos", stats["high_findings"], delta_color="inverse")
    
    st.divider()
    
    # Gráficos de tendencias si hay datos
    if scans:
        col_left, col_right = st.columns([2, 1])
        
        with col_left:
            # Scores por escaneo
            df_scores = []
            for s in scans[:20]:
                sc = db.get_scores(s.id)
                if sc:
                    df_scores.append({
                        "Scan": f"#{s.id}",
                        "Target": s.target_url[:30] + "..." if len(s.target_url) > 30 else s.target_url,
                        "Security": sc.security_score,
                        "Quality": sc.quality_score,
                        "Intelligence": sc.intelligence_score,
                        "Fecha": s.created_at
                    })
            
            if df_scores:
                df = pd.DataFrame(df_scores)
                fig = px.line(df, x="Fecha", y=["Security", "Quality", "Intelligence"],
                              title="Evolucion de Scores", markers=True)
                fig.update_layout(height=350, legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1))
                st.plotly_chart(fig, use_container_width=True)
        
        with col_right:
            # Distribución severidad (últimos 5 escaneos)
            all_findings = []
            for s in scans[:5]:
                all_findings.extend(db.get_findings(s.id))
            
            if all_findings:
                sev_counts = {}
                for f in all_findings:
                    sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
                
                fig = px.pie(
                    values=list(sev_counts.values()),
                    names=[k.upper() for k in sev_counts.keys()],
                    title="Hallazgos por Severidad (ultimos 5)",
                    color_discrete_map={
                        "CRITICAL": "#ff4444",
                        "HIGH": "#ff8800",
                        "MEDIUM": "#ffcc00",
                        "LOW": "#4488ff",
                        "INFO": "#888888",
                    }
                )
                fig.update_traces(textposition='inside', textinfo='percent+label')
                fig.update_layout(height=350, showlegend=False)
                st.plotly_chart(fig, use_container_width=True)
    
    # Tabla de escaneos recientes
    st.subheader("Escaneos Recientes")
    if scans:
        data = []
        for scan in scans[:10]:
            scores = db.get_scores(scan.id)
            data.append({
                "ID": scan.id,
                "Target": scan.target_url,
                "Estado": scan.status.value,
                "Modulos": ", ".join(scan.modules_run) if scan.modules_run else "N/A",
                "Fecha": scan.created_at.strftime("%Y-%m-%d %H:%M") if scan.created_at else "N/A",
                "Duracion": f"{scan.duration_seconds:.1f}s" if scan.duration_seconds else "N/A",
                "Security": scores.security_score if scores else 0,
                "Quality": scores.quality_score if scores else 0,
                "Intelligence": scores.intelligence_score if scores else 0,
            })
        
        df = pd.DataFrame(data)
        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True,
            column_config={
                "ID": st.column_config.NumberColumn("ID", width="small"),
                "Target": st.column_config.TextColumn("Target", width="large"),
                "Estado": st.column_config.TextColumn("Estado", width="medium"),
                "Security": st.column_config.ProgressColumn("Security", min_value=0, max_value=100, format="%d"),
                "Quality": st.column_config.ProgressColumn("Quality", min_value=0, max_value=100, format="%d"),
                "Intelligence": st.column_config.ProgressColumn("Intelligence", min_value=0, max_value=100, format="%d"),
            },
        )
    else:
        st.info("No hay escaneos registrados. Ejecuta tu primera auditoria con la CLI.")


# ============================================================
# TAB 2: DETALLE TÉCNICO (Vista Completa)
# ============================================================
def render_tab_detalle():
    st.subheader("Detalle Tecnico")
    
    scans = get_scans_data()
    if not scans:
        st.info("No hay escaneos disponibles.")
        return
    
    # Selector de escaneo
    scan_options = {f"#{s.id} - {s.target_url}": s.id for s in scans}
    selected_key = st.selectbox("Seleccionar escaneo", options=list(scan_options.keys()))
    scan_id = scan_options[selected_key]
    
    scan, findings, technologies, scores, pages = get_scan_details(scan_id)
    
    if not scan:
        st.error(f"Escaneo {scan_id} no encontrado")
        return
    
    # Header del escaneo
    status_colors = {"completed": "green", "failed": "red", "running": "orange", "pending": "blue", "cancelled": "gray"}
    status_color = status_colors.get(scan.status.value, "gray")
    
    st.markdown(f"""
    **Escaneo #{scan.id}** | **Target:** {scan.target_url} | **Estado:** <span style="color:{status_color}">{scan.status.value.upper()}</span> | **Duracion:** {scan.duration_seconds:.1f}s
    """, unsafe_allow_html=True)
    
    # Scores con gauges
    if scores:
        col1, col2, col3 = st.columns(3)
        with col1:
            render_score_gauge("Security", scores.security_score, "red" if scores.security_score < 50 else "orange" if scores.security_score < 75 else "green")
        with col2:
            render_score_gauge("Quality", scores.quality_score, "red" if scores.quality_score < 50 else "orange" if scores.quality_score < 75 else "green")
        with col3:
            render_score_gauge("Intelligence", scores.intelligence_score, "red" if scores.intelligence_score < 30 else "orange" if scores.intelligence_score < 70 else "green")
    
    st.divider()
    
    # Sub-tabs para detalle
    subtab1, subtab2, subtab3, subtab4 = st.tabs(["Hallazgos", "Tecnologias", "Paginas", "Exportar"])
    
    with subtab1:
        render_findings_detail(findings)
    
    with subtab2:
        render_technologies_detail(technologies)
    
    with subtab3:
        render_pages_detail(pages)
    
    with subtab4:
        render_export_options(scan_id, scan, findings, technologies, pages, scores)


def render_findings_detail(findings):
    if not findings:
        st.info("No hay hallazgos en este escaneo.")
        return
    
    # Filtros
    col1, col2, col3 = st.columns(3)
    with col1:
        severity_filter = st.multiselect(
            "Filtrar por severidad",
            options=[s.value.upper() for s in FindingSeverity],
            default=[s.value.upper() for s in FindingSeverity]
        )
    with col2:
        module_filter = st.multiselect(
            "Filtrar por modulo",
            options=list(set(f.module for f in findings)),
            default=list(set(f.module for f in findings))
        )
    with col3:
        search = st.text_input("Buscar", placeholder="Filtrar titulo/descripcion...")
    
    # Aplicar filtros
    filtered = findings
    if severity_filter:
        filtered = [f for f in filtered if f.severity.value.upper() in severity_filter]
    if module_filter:
        filtered = [f for f in filtered if f.module in module_filter]
    if search:
        search_lower = search.lower()
        filtered = [f for f in filtered if search_lower in f.title.lower() or search_lower in f.description.lower()]
    
    # Ordenar por severidad
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    filtered.sort(key=lambda f: severity_order.get(f.severity.value, 5))
    
    # Mostrar como tarjetas expandidas
    st.write(f"Mostrando {len(filtered)} de {len(findings)} hallazgos")
    
    for f in filtered:
        severity_class = get_severity_class(f.severity.value)
        with st.container():
            st.markdown(f"""
            <div class="{severity_class}" style="padding: 12px; margin: 8px 0; border-radius: 4px;">
                <strong>[{f.severity.value.upper()}] {f.title}</strong> 
                <span style="color: #666; font-size: 0.9em;">({f.module})</span>
            </div>
            """, unsafe_allow_html=True)
            
            with st.expander("Ver detalles"):
                col1, col2 = st.columns(2)
                with col1:
                    st.write(f"**Categoria:** {f.category}")
                    st.write(f"**Modulo:** {f.module}")
                    st.write(f"**Severidad:** {f.severity.value.upper()}")
                    if f.cvss_score:
                        st.write(f"**CVSS:** {f.cvss_score}")
                    if f.cwe_id:
                        st.write(f"**CWE:** {f.cwe_id}")
                with col2:
                    st.write(f"**Descripcion:** {f.description}")
                    st.write(f"**Recomendacion:** {f.recommendation}")
                
                if f.evidence:
                    try:
                        ev = json.loads(f.evidence)
                        st.json(ev)
                    except:
                        st.text(f.evidence[:500])


def render_technologies_detail(technologies):
    if not technologies:
        st.info("No se detectaron tecnologias en este escaneo.")
        return
    
    # Agrupar por categoría
    by_category = {}
    for t in technologies:
        by_category.setdefault(t.category, []).append(t)
    
    for category, techs in sorted(by_category.items()):
        badge_class = get_tech_badge_class(category)
        st.markdown(f"### {category.title()}")
        
        html_badges = ""
        for t in techs:
            version = f" v{t.version}" if t.version else ""
            conf = f" ({t.confidence:.0%})" if t.confidence < 1 else ""
            html_badges += f'<span class="tech-badge {badge_class}">{t.name}{version}{conf}</span> '
        
        st.markdown(html_badges, unsafe_allow_html=True)
        st.write("")


def render_pages_detail(pages):
    if not pages:
        st.info("No hay paginas rastreadas en este escaneo.")
        return
    
    data = []
    for p in pages:
        data.append({
            "URL": p.url,
            "Titulo": p.title or "N/A",
            "Status": p.status_code,
            "Tipo": p.content_type,
            "Tamano KB": round(p.content_length / 1024, 1) if p.content_length else 0,
            "Tiempo ms": p.load_time_ms,
            "Profundidad": p.depth,
        })
    
    df = pd.DataFrame(data)
    
    # Gráfico tiempos de carga
    fig = px.histogram(df, x="Tiempo ms", nbins=20, title="Distribucion Tiempos de Carga")
    st.plotly_chart(fig, use_container_width=True)
    
    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Status": st.column_config.NumberColumn("Status", width="small"),
            "Tamano KB": st.column_config.NumberColumn("Tamano KB", format="%.1f"),
            "Tiempo ms": st.column_config.ProgressColumn("Tiempo ms", min_value=0, max_value=5000),
        },
    )


def render_export_options(scan_id, scan, findings, technologies, pages, scores):
    st.subheader("Generar Reportes")
    
    col1, col2 = st.columns(2)
    
    with col1:
        if st.button("Generar Reporte Ejecutivo (TXT)", use_container_width=True):
            from cyberaudit.reports import generate_reports_for_scan
            result = generate_reports_for_scan(scan_id, ['txt'])
            st.success(f"Generado: {result.get('executive_txt', 'N/A')}")
    
    with col2:
        if st.button("Generar Reporte Tecnico (TXT)", use_container_width=True):
            from cyberaudit.reports import generate_reports_for_scan
            result = generate_reports_for_scan(scan_id, ['txt'])
            st.success(f"Generado: {result.get('technical_txt', 'N/A')}")
    
    col3, col4 = st.columns(2)
    with col3:
        if st.button("Generar JSON Completo", use_container_width=True):
            from cyberaudit.reports import generate_reports_for_scan
            result = generate_reports_for_scan(scan_id, ['json'])
            st.success(f"Generado: {result.get('json', 'N/A')}")
    
    with col4:
        if st.button("Generar Todo (TXT + JSON)", use_container_width=True):
            from cyberaudit.reports import generate_reports_for_scan
            result = generate_reports_for_scan(scan_id, ['txt', 'json'])
            for k, v in result.items():
                st.success(f"{k}: {v}")
    
    # Descarga directa JSON
    if findings:
        json_data = {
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
                    "evidence": f.evidence,
                }
                for f in findings
            ],
            "technologies": [
                {"name": t.name, "category": t.category, "version": t.version, "confidence": t.confidence}
                for t in technologies
            ],
            "pages": [
                {"url": p.url, "title": p.title, "status_code": p.status_code, "load_time_ms": p.load_time_ms}
                for p in pages
            ],
            "scores": {
                "security": scores.security_score if scores else 0,
                "quality": scores.quality_score if scores else 0,
                "intelligence": scores.intelligence_score if scores else 0,
            } if scores else None,
        }
        
        st.download_button(
            label="Descargar JSON",
            data=json.dumps(json_data, indent=2),
            file_name=f"cyberaudit_scan_{scan_id}_{datetime.now().strftime('%Y%m%d')}.json",
            mime="application/json",
            use_container_width=True
        )


# ============================================================
# TAB 3: REPORTES (Generación y Visualización)
# ============================================================
def render_tab_reportes():
    st.subheader("Centro de Reportes")
    
    scans = get_scans_data()
    if not scans:
        st.info("No hay escaneos para generar reportes.")
        return
    
    # Selector
    scan_options = {f"#{s.id} - {s.target_url}": s.id for s in scans}
    selected_key = st.selectbox("Seleccionar escaneo para reporte", options=list(scan_options.keys()))
    scan_id = scan_options[selected_key]
    
    scan, findings, technologies, scores, pages = get_scan_details(scan_id)
    
    if not scan:
        return
    
    # Vista previa del reporte ejecutivo
    st.markdown("### Vista Previa - Reporte Ejecutivo")
    
    from cyberaudit.reports import ReportGenerator, ReportData
    report_data = ReportData(scan=scan, findings=findings, technologies=technologies, pages=pages, scores=scores)
    generator = ReportGenerator()
    executive = generator.generate_executive_report(report_data)
    
    st.code(executive, language="text")
    
    st.divider()
    
    # Opciones de generación
    st.markdown("### Generar y Descargar")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("Ejecutivo TXT", use_container_width=True):
            result = generator.save_reports(report_data, ['txt'])
            st.success(f"OK: {result.get('executive_txt')}")
    
    with col2:
        if st.button("Tecnico TXT", use_container_width=True):
            result = generator.save_reports(report_data, ['txt'])
            st.success(f"OK: {result.get('technical_txt')}")
    
    with col3:
        if st.button("JSON Completo", use_container_width=True):
            result = generator.save_reports(report_data, ['json'])
            st.success(f"OK: {result.get('json')}")
    
    # Descarga directa
    st.download_button(
        label="Descargar Ejecutivo (TXT)",
        data=executive,
        file_name=f"reporte_ejecutivo_{scan_id}_{datetime.now().strftime('%Y%m%d')}.txt",
        mime="text/plain",
        use_container_width=True
    )
    
    # Listar reportes generados
    st.markdown("### Reportes Generados")
    reports_dir = Path("reports/output")
    if reports_dir.exists():
        report_files = sorted(reports_dir.glob(f"*{scan_id}*"), reverse=True)
        if report_files:
            for f in report_files[:10]:
                col1, col2, col3 = st.columns([3, 1, 1])
                with col1:
                    st.text(f.name)
                with col2:
                    st.text(f"{f.stat().st_size / 1024:.1f} KB")
                with col3:
                    with open(f, "rb") as fp:
                        st.download_button("Descargar", fp, file_name=f.name, key=f"dl_{f.name}")
        else:
            st.info("No hay reportes generados para este escaneo.")


# ============================================================
# MAIN
# ============================================================
def main():
    render_header()
    
    # Sidebar
    with st.sidebar:
        st.markdown("## CyberAudit Pro")
        st.caption(f"v{config.app.version}")
        
        # Navegación principal - 3 TABS
        page = st.radio(
            "Navegacion",
            ["Dashboard", "Detalle Tecnico", "Reportes"],
            index=0,
        )
        
        st.divider()
        st.markdown("### Acciones Rapidas")
        if st.button("Limpiar Cache", use_container_width=True):
            st.cache_data.clear()
            st.success("Cache limpiado")
            st.rerun()
        
        st.markdown("---")
        st.caption("CyberAudit Pro - Auditoria Web Integral")
    
    # Renderizar tab seleccionado
    if page == "Dashboard":
        render_tab_dashboard()
    elif page == "Detalle Tecnico":
        render_tab_detalle()
    elif page == "Reportes":
        render_tab_reportes()


if __name__ == "__main__":
    main()