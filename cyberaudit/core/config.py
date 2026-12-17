"""Gestión de configuración para CyberAudit Pro."""

from pathlib import Path
from typing import Any, Optional
from functools import lru_cache

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppConfig(BaseModel):
    name: str = "CyberAudit Pro"
    version: str = "1.0.0"
    debug: bool = False
    user_agent: str = "CyberAuditPro/1.0"


class DatabaseConfig(BaseModel):
    type: str = "sqlite"
    path: str = "data/cyberaudit.db"
    backup_enabled: bool = True
    backup_interval_hours: int = 24


class LoggingConfig(BaseModel):
    level: str = "INFO"
    format: str = "{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}"
    file_path: str = "logs/cyberaudit.log"
    rotation: str = "10 MB"
    retention: str = "30 days"
    compression: str = "zip"


class RateLimitingConfig(BaseModel):
    requests_per_second: float = 2.0
    max_concurrent: int = 5
    respect_robots_txt: bool = True
    delay_between_requests_ms: int = 500


class PortScannerConfig(BaseModel):
    enabled: bool = True
    default_ports: str = "top100"
    custom_ports: str = ""
    timeout_seconds: int = 5
    max_concurrent_scans: int = 50
    nmap_timing_template: int = 4


class VulnerabilityScannerConfig(BaseModel):
    enabled: bool = True
    check_sql_injection: bool = True
    check_xss_reflected: bool = True
    check_sensitive_files: bool = True
    check_directory_listing: bool = True
    check_insecure_configs: bool = True
    sensitive_files_list: list[str] = Field(default_factory=list)
    timeout_seconds: int = 10
    max_payloads_per_test: int = 20


class SSLCheckerConfig(BaseModel):
    enabled: bool = True
    check_certificate_chain: bool = True
    check_expiration: bool = True
    check_tls_version: bool = True
    check_weak_ciphers: bool = True
    min_tls_version: str = "1.2"
    expiration_warning_days: int = 30
    timeout_seconds: int = 10


class HeadersAnalyzerConfig(BaseModel):
    enabled: bool = True
    required_headers: list[str] = Field(default_factory=list)
    scoring: dict = Field(default_factory=dict)


class SecurityConfig(BaseModel):
    port_scanner: PortScannerConfig = Field(default_factory=PortScannerConfig)
    vulnerability_scanner: VulnerabilityScannerConfig = Field(default_factory=VulnerabilityScannerConfig)
    ssl_checker: SSLCheckerConfig = Field(default_factory=SSLCheckerConfig)
    headers_analyzer: HeadersAnalyzerConfig = Field(default_factory=HeadersAnalyzerConfig)


class CrawlerConfig(BaseModel):
    enabled: bool = True
    max_depth: int = 3
    max_pages: int = 500
    respect_robots_txt: bool = True
    follow_external_links: bool = False
    allowed_domains: list[str] = Field(default_factory=list)
    excluded_patterns: list[str] = Field(default_factory=list)
    timeout_seconds: int = 30
    wait_for_network_idle: bool = True


class BugHunterConfig(BaseModel):
    enabled: bool = True
    capture_console_errors: bool = True
    capture_network_failures: bool = True
    capture_screenshots: bool = True
    video_recording: bool = False
    viewport_width: int = 1280
    viewport_height: int = 720


class LinkCheckerConfig(BaseModel):
    enabled: bool = True
    check_internal_links: bool = True
    check_external_links: bool = True
    follow_redirects: bool = True
    max_redirects: int = 5
    timeout_seconds: int = 10
    status_codes_broken: list[int] = Field(default_factory=lambda: [404, 500, 502, 503, 504])


class FormTesterConfig(BaseModel):
    enabled: bool = True
    test_required_fields: bool = True
    test_validation: bool = True
    test_submission: bool = True
    test_csrf: bool = False
    timeout_seconds: int = 15


class QualityConfig(BaseModel):
    crawler: CrawlerConfig = Field(default_factory=CrawlerConfig)
    bug_hunter: BugHunterConfig = Field(default_factory=BugHunterConfig)
    link_checker: LinkCheckerConfig = Field(default_factory=LinkCheckerConfig)
    form_tester: FormTesterConfig = Field(default_factory=FormTesterConfig)


class TechDetectorConfig(BaseModel):
    enabled: bool = True
    detect_frameworks: bool = True
    detect_cms: bool = True
    detect_servers: bool = True
    detect_cdns: bool = True
    detect_analytics: bool = True
    custom_signatures_file: str = "data/tech_signatures.yaml"


class ScraperConfig(BaseModel):
    enabled: bool = True
    max_items_per_page: int = 100
    handle_pagination: bool = True
    pagination_selectors: list[str] = Field(default_factory=list)
    wait_for_selector: Optional[str] = None
    scroll_to_load: bool = False
    max_scroll_attempts: int = 10


class MonitorConfig(BaseModel):
    enabled: bool = True
    check_interval_hours: int = 24
    detect_content_changes: bool = True
    detect_structure_changes: bool = True
    detect_technology_changes: bool = True
    alert_on_critical_changes: bool = True
    diff_threshold_percent: float = 5.0


class IntelligenceConfig(BaseModel):
    tech_detector: TechDetectorConfig = Field(default_factory=TechDetectorConfig)
    scraper: ScraperConfig = Field(default_factory=ScraperConfig)
    monitor: MonitorConfig = Field(default_factory=MonitorConfig)


class DashboardConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8501
    theme: str = "dark"
    page_title: str = "CyberAudit Pro Dashboard"
    page_icon: str = "🛡️"
    layout: str = "wide"
    initial_sidebar_state: str = "expanded"
    enable_cors: bool = False
    enable_xsrf_protection: bool = True


class ReportsConfig(BaseModel):
    output_dir: str = "reports/output"
    templates_dir: str = "reports/templates"
    formats: list[str] = Field(default_factory=lambda: ["html", "pdf", "json", "csv", "excel"])
    executive_report: bool = True
    technical_report: bool = True
    include_charts: bool = True
    include_screenshots: bool = True
    max_screenshots_per_report: int = 20


class SecurityScoringConfig(BaseModel):
    open_port_penalty: int = 10
    critical_vuln_penalty: int = 20
    medium_vuln_penalty: int = 10
    weak_ssl_penalty: int = 15
    missing_header_penalty: int = 5
    base_score: int = 100


class QualityScoringConfig(BaseModel):
    broken_link_penalty: int = 2
    js_error_penalty: int = 5
    failed_form_penalty: int = 10
    broken_image_penalty: int = 1
    slow_load_penalty_per_sec: int = 5
    base_score: int = 100


class IntelligenceScoringConfig(BaseModel):
    tech_detected_bonus: int = 2
    data_extracted_bonus_per_100: int = 1
    monitored_site_bonus: int = 5
    base_score: int = 0
    max_score: int = 100


class ScoringConfig(BaseModel):
    security: SecurityScoringConfig = Field(default_factory=SecurityScoringConfig)
    quality: QualityScoringConfig = Field(default_factory=QualityScoringConfig)
    intelligence: IntelligenceScoringConfig = Field(default_factory=IntelligenceScoringConfig)


class PathsConfig(BaseModel):
    data_dir: str = "data"
    logs_dir: str = "logs"
    reports_dir: str = "reports/output"
    screenshots_dir: str = "data/screenshots"
    exports_dir: str = "data/exports"
    signatures_dir: str = "data/signatures"


class Config(BaseModel):
    app: AppConfig = Field(default_factory=AppConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    rate_limiting: RateLimitingConfig = Field(default_factory=RateLimitingConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    quality: QualityConfig = Field(default_factory=QualityConfig)
    intelligence: IntelligenceConfig = Field(default_factory=IntelligenceConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)
    reports: ReportsConfig = Field(default_factory=ReportsConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        extra="ignore",
    )

    config_path: str = "config.yaml"
    local_config_path: Optional[str] = "config.local.yaml"


@lru_cache
def load_config(config_path: str = "config.yaml", local_config_path: Optional[str] = "config.local.yaml") -> Config:
    """Carga la configuración desde archivos YAML."""
    base_path = Path(config_path)
    local_path = Path(local_config_path) if local_config_path else None

    if not base_path.exists():
        raise FileNotFoundError(f"Archivo de configuración no encontrado: {config_path}")

    with open(base_path, "r", encoding="utf-8") as f:
        config_data = yaml.safe_load(f) or {}

    # Sobrescribir con config.local.yaml si existe
    if local_path and local_path.exists():
        with open(local_path, "r", encoding="utf-8") as f:
            local_data = yaml.safe_load(f) or {}
        config_data = _deep_merge(config_data, local_data)

    return Config(**config_data)


def _deep_merge(base: dict, override: dict) -> dict:
    """Merge profundo de diccionarios."""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def get_config() -> Config:
    """Obtiene la configuración cargada (singleton)."""
    settings = Settings()
    return load_config(settings.config_path, settings.local_config_path)