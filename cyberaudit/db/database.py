"""Capa de base de datos para CyberAudit Pro usando SQLite."""

import sqlite3
import json
import atexit
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Optional, List, Dict
from dataclasses import dataclass, asdict
from enum import Enum

from cyberaudit.core.config import get_config, DatabaseConfig
from cyberaudit.core.logging import get_logger, setup_logging

logger = get_logger("database")


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Scan:
    id: Optional[int] = None
    target_url: str = ""
    status: ScanStatus = ScanStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    modules_run: List[str] = None
    config_snapshot: str = ""  # JSON
    error_message: Optional[str] = None
    created_at: Optional[datetime] = None

    def __post_init__(self):
        if self.modules_run is None:
            self.modules_run = []
        if self.created_at is None:
            self.created_at = datetime.utcnow()


@dataclass
class Finding:
    id: Optional[int] = None
    scan_id: int = 0
    module: str = ""
    category: str = ""
    title: str = ""
    description: str = ""
    severity: FindingSeverity = FindingSeverity.INFO
    evidence: str = ""  # JSON
    recommendation: str = ""
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    created_at: Optional[datetime] = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.utcnow()


@dataclass
class Technology:
    id: Optional[int] = None
    scan_id: int = 0
    name: str = ""
    category: str = ""  # framework, cms, server, cdn, analytics, etc.
    version: Optional[str] = None
    confidence: float = 0.0
    evidence: str = ""  # JSON
    detected_at: Optional[datetime] = None

    def __post_init__(self):
        if self.detected_at is None:
            self.detected_at = datetime.utcnow()


@dataclass
class Page:
    id: Optional[int] = None
    scan_id: int = 0
    url: str = ""
    title: str = ""
    status_code: int = 0
    content_type: str = ""
    content_length: int = 0
    load_time_ms: int = 0
    depth: int = 0
    parent_url: Optional[str] = None
    headers: str = ""  # JSON
    cookies: str = ""  # JSON
    crawled_at: Optional[datetime] = None

    def __post_init__(self):
        if self.crawled_at is None:
            self.crawled_at = datetime.utcnow()


@dataclass
class ScoredResult:
    scan_id: int = 0
    security_score: int = 0
    quality_score: int = 0
    intelligence_score: int = 0
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    calculated_at: Optional[datetime] = None

    def __post_init__(self):
        if self.calculated_at is None:
            self.calculated_at = datetime.utcnow()


class Database:
    """Gestor de base de datos SQLite para CyberAudit Pro."""

    def __init__(self, config: DatabaseConfig | None = None):
        self.config = config or get_config().database
        self.db_path = Path(self.config.path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._connection: Optional[sqlite3.Connection] = None
        self._init_db()
        atexit.register(self.close)

    def _get_connection(self) -> sqlite3.Connection:
        """Obtiene o crea la conexión a la base de datos."""
        if self._connection is None:
            self._connection = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                # No usar PARSE_DECLTYPES para evitar problemas con formatos de timestamp
                detect_types=0
            )
            self._connection.row_factory = sqlite3.Row
            # Optimizaciones
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=NORMAL")
            self._connection.execute("PRAGMA cache_size=10000")
            self._connection.execute("PRAGMA temp_store=MEMORY")
        return self._connection

    def _init_db(self) -> None:
        """Inicializa las tablas de la base de datos."""
        conn = self._get_connection()
        cursor = conn.cursor()

        # Tabla de escaneos
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                started_at TIMESTAMP,
                completed_at TIMESTAMP,
                duration_seconds REAL,
                modules_run TEXT,  -- JSON array
                config_snapshot TEXT,  -- JSON
                error_message TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabla de hallazgos
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                module TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT NOT NULL DEFAULT 'info',
                evidence TEXT,  -- JSON
                recommendation TEXT,
                cvss_score REAL,
                cwe_id TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
        """)

        # Tabla de tecnologías detectadas
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS technologies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                version TEXT,
                confidence REAL DEFAULT 0.0,
                evidence TEXT,  -- JSON
                detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
        """)

        # Tabla de páginas rastreadas
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS pages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                title TEXT,
                status_code INTEGER,
                content_type TEXT,
                content_length INTEGER,
                load_time_ms INTEGER,
                depth INTEGER DEFAULT 0,
                parent_url TEXT,
                headers TEXT,  -- JSON
                cookies TEXT,  -- JSON
                crawled_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
        """)

        # Tabla de scores calculados
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scores (
                scan_id INTEGER PRIMARY KEY,
                security_score INTEGER DEFAULT 0,
                quality_score INTEGER DEFAULT 0,
                intelligence_score INTEGER DEFAULT 0,
                total_findings INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                calculated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
        """)

        # Índices para rendimiento
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_technologies_scan_id ON technologies(scan_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_pages_scan_id ON pages(scan_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at)")

        conn.commit()
        logger.info(f"Base de datos inicializada en: {self.db_path}")

    @contextmanager
    def transaction(self):
        """Context manager para transacciones."""
        conn = self._get_connection()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    # --- Scans ---

    def create_scan(self, target_url: str, modules: List[str], config_snapshot: dict) -> int:
        """Crea un nuevo escaneo y retorna su ID."""
        with self.transaction() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO scans (target_url, status, modules_run, config_snapshot, started_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                target_url,
                ScanStatus.RUNNING.value,
                json.dumps(modules),
                json.dumps(config_snapshot),
                datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
            ))
            scan_id = cursor.lastrowid
            logger.info(f"Escaneo creado: ID={scan_id}, Target={target_url}")
            return scan_id

    def update_scan_status(self, scan_id: int, status: ScanStatus, error: str | None = None) -> None:
        """Actualiza el estado de un escaneo."""
        with self.transaction() as conn:
            cursor = conn.cursor()
            if status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
                now_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
                cursor.execute("""
                    UPDATE scans
                    SET status = ?, completed_at = ?, error_message = ?,
                        duration_seconds = (julianday(?) - julianday(started_at)) * 86400
                    WHERE id = ?
                """, (status.value, now_str, error, now_str, scan_id))
            else:
                cursor.execute("UPDATE scans SET status = ? WHERE id = ?", (status.value, scan_id))

    def get_scan(self, scan_id: int) -> Optional[Scan]:
        """Obtiene un escaneo por ID."""
        cursor = self._get_connection().cursor()
        cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        if row:
            return self._row_to_scan(row)
        return None

    def get_scans(self, limit: int = 100, offset: int = 0, status: ScanStatus | None = None) -> List[Scan]:
        """Obtiene lista de escaneos."""
        cursor = self._get_connection().cursor()
        if status:
            cursor.execute(
                "SELECT * FROM scans WHERE status = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (status.value, limit, offset)
            )
        else:
            cursor.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset)
            )
        return [self._row_to_scan(row) for row in cursor.fetchall()]

    def _row_to_scan(self, row: sqlite3.Row) -> Scan:
        def parse_dt(val):
            if val is None:
                return None
            if isinstance(val, datetime):
                return val
            if isinstance(val, str):
                # Manejar ambos formatos: ISO (con T) y SQLite (con espacio)
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            if isinstance(val, bytes):
                # SQLite's converter sometimes returns bytes
                val = val.decode('utf-8')
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            return None

        return Scan(
            id=row["id"],
            target_url=row["target_url"],
            status=ScanStatus(row["status"]),
            started_at=parse_dt(row["started_at"]),
            completed_at=parse_dt(row["completed_at"]),
            duration_seconds=row["duration_seconds"],
            modules_run=json.loads(row["modules_run"]) if row["modules_run"] else [],
            config_snapshot=row["config_snapshot"] or "",
            error_message=row["error_message"],
            created_at=parse_dt(row["created_at"]),
        )

    # --- Findings ---

    def add_finding(self, finding: Finding) -> int:
        """Agrega un hallazgo."""
        with self.transaction() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO findings (scan_id, module, category, title, description, severity, evidence, recommendation, cvss_score, cwe_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding.scan_id,
                finding.module,
                finding.category,
                finding.title,
                finding.description,
                finding.severity.value,
                finding.evidence,
                finding.recommendation,
                finding.cvss_score,
                finding.cwe_id,
            ))
            return cursor.lastrowid

    def add_findings_bulk(self, findings: List[Finding]) -> int:
        """Agrega múltiples hallazgos en una transacción."""
        with self.transaction() as conn:
            cursor = conn.cursor()
            data = [
                (
                    f.scan_id, f.module, f.category, f.title, f.description,
                    f.severity.value, f.evidence, f.recommendation, f.cvss_score, f.cwe_id
                )
                for f in findings
            ]
            cursor.executemany("""
                INSERT INTO findings (scan_id, module, category, title, description, severity, evidence, recommendation, cvss_score, cwe_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, data)
            return len(findings)

    def get_findings(self, scan_id: int, severity: FindingSeverity | None = None) -> List[Finding]:
        """Obtiene hallazgos de un escaneo."""
        cursor = self._get_connection().cursor()
        if severity:
            cursor.execute(
                "SELECT * FROM findings WHERE scan_id = ? AND severity = ? ORDER BY severity DESC, created_at",
                (scan_id, severity.value)
            )
        else:
            cursor.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity DESC, created_at",
                (scan_id,)
            )
        return [self._row_to_finding(row) for row in cursor.fetchall()]

    def _row_to_finding(self, row: sqlite3.Row) -> Finding:
        def parse_dt(val):
            if val is None:
                return None
            if isinstance(val, datetime):
                return val
            if isinstance(val, str):
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            if isinstance(val, bytes):
                val = val.decode('utf-8')
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            return None

        return Finding(
            id=row["id"],
            scan_id=row["scan_id"],
            module=row["module"],
            category=row["category"],
            title=row["title"],
            description=row["description"] or "",
            severity=FindingSeverity(row["severity"]),
            evidence=row["evidence"] or "",
            recommendation=row["recommendation"] or "",
            cvss_score=row["cvss_score"],
            cwe_id=row["cwe_id"],
            created_at=parse_dt(row["created_at"]),
        )

    # --- Technologies ---

    def add_technology(self, tech: Technology) -> int:
        """Agrega una tecnología detectada."""
        with self.transaction() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO technologies (scan_id, name, category, version, confidence, evidence)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (tech.scan_id, tech.name, tech.category, tech.version, tech.confidence, tech.evidence))
            return cursor.lastrowid

    def get_technologies(self, scan_id: int) -> List[Technology]:
        """Obtiene tecnologías de un escaneo."""
        cursor = self._get_connection().cursor()
        cursor.execute("SELECT * FROM technologies WHERE scan_id = ? ORDER BY category, name", (scan_id,))
        return [self._row_to_technology(row) for row in cursor.fetchall()]

    def _row_to_technology(self, row: sqlite3.Row) -> Technology:
        def parse_dt(val):
            if val is None:
                return None
            if isinstance(val, datetime):
                return val
            if isinstance(val, str):
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            if isinstance(val, bytes):
                val = val.decode('utf-8')
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            return None

        return Technology(
            id=row["id"],
            scan_id=row["scan_id"],
            name=row["name"],
            category=row["category"],
            version=row["version"],
            confidence=row["confidence"] or 0.0,
            evidence=row["evidence"] or "",
            detected_at=parse_dt(row["detected_at"]),
        )

    # --- Pages ---

    def add_page(self, page: Page) -> int:
        """Agrega una página rastreada."""
        with self.transaction() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO pages (scan_id, url, title, status_code, content_type, content_length,
                                   load_time_ms, depth, parent_url, headers, cookies)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                page.scan_id, page.url, page.title, page.status_code, page.content_type,
                page.content_length, page.load_time_ms, page.depth, page.parent_url,
                page.headers, page.cookies
            ))
            return cursor.lastrowid

    def get_pages(self, scan_id: int) -> List[Page]:
        """Obtiene páginas de un escaneo."""
        cursor = self._get_connection().cursor()
        cursor.execute("SELECT * FROM pages WHERE scan_id = ? ORDER BY depth, url", (scan_id,))
        return [self._row_to_page(row) for row in cursor.fetchall()]

    def _row_to_page(self, row: sqlite3.Row) -> Page:
        def parse_dt(val):
            if val is None:
                return None
            if isinstance(val, datetime):
                return val
            if isinstance(val, str):
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            if isinstance(val, bytes):
                val = val.decode('utf-8')
                if 'T' in val:
                    return datetime.fromisoformat(val.replace('T', ' '))
                return datetime.fromisoformat(val)
            return None

        return Page(
            id=row["id"],
            scan_id=row["scan_id"],
            url=row["url"],
            title=row["title"] or "",
            status_code=row["status_code"] or 0,
            content_type=row["content_type"] or "",
            content_length=row["content_length"] or 0,
            load_time_ms=row["load_time_ms"] or 0,
            depth=row["depth"] or 0,
            parent_url=row["parent_url"],
            headers=row["headers"] or "",
            cookies=row["cookies"] or "",
            crawled_at=parse_dt(row["crawled_at"]),
        )

    # --- Scores ---

    def save_scores(self, scores: ScoredResult) -> None:
        """Guarda o actualiza scores de un escaneo."""
        with self.transaction() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO scores
                (scan_id, security_score, quality_score, intelligence_score,
                 total_findings, critical_count, high_count, medium_count, low_count, info_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scores.scan_id, scores.security_score, scores.quality_score, scores.intelligence_score,
                scores.total_findings, scores.critical_count, scores.high_count,
                scores.medium_count, scores.low_count, scores.info_count
            ))

    def get_scores(self, scan_id: int) -> Optional[ScoredResult]:
        """Obtiene scores de un escaneo."""
        cursor = self._get_connection().cursor()
        cursor.execute("SELECT * FROM scores WHERE scan_id = ?", (scan_id,))
        row = cursor.fetchone()
        if row:
            def parse_dt(val):
                if val is None:
                    return None
                if isinstance(val, datetime):
                    return val
                if isinstance(val, str):
                    if 'T' in val:
                        return datetime.fromisoformat(val.replace('T', ' '))
                    return datetime.fromisoformat(val)
                if isinstance(val, bytes):
                    val = val.decode('utf-8')
                    if 'T' in val:
                        return datetime.fromisoformat(val.replace('T', ' '))
                    return datetime.fromisoformat(val)
                return None

            return ScoredResult(
                scan_id=row["scan_id"],
                security_score=row["security_score"],
                quality_score=row["quality_score"],
                intelligence_score=row["intelligence_score"],
                total_findings=row["total_findings"],
                critical_count=row["critical_count"],
                high_count=row["high_count"],
                medium_count=row["medium_count"],
                low_count=row["low_count"],
                info_count=row["info_count"],
                calculated_at=parse_dt(row["calculated_at"]),
            )
        return None

    # --- Stats ---

    def get_stats(self) -> Dict[str, Any]:
        """Obtiene estadísticas generales."""
        cursor = self._get_connection().cursor()
        stats = {}

        cursor.execute("SELECT COUNT(*) as total FROM scans")
        stats["total_scans"] = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) as total FROM scans WHERE status = 'completed'")
        stats["completed_scans"] = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) as total FROM findings WHERE severity = 'critical'")
        stats["critical_findings"] = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) as total FROM findings WHERE severity = 'high'")
        stats["high_findings"] = cursor.fetchone()["total"]

        cursor.execute("SELECT AVG(security_score) as avg FROM scores")
        row = cursor.fetchone()
        stats["avg_security_score"] = round(row["avg"] or 0, 1)

        cursor.execute("SELECT AVG(quality_score) as avg FROM scores")
        row = cursor.fetchone()
        stats["avg_quality_score"] = round(row["avg"] or 0, 1)

        cursor.execute("SELECT AVG(intelligence_score) as avg FROM scores")
        row = cursor.fetchone()
        stats["avg_intelligence_score"] = round(row["avg"] or 0, 1)

        return stats

    def close(self) -> None:
        """Cierra la conexión a la base de datos."""
        if self._connection:
            self._connection.close()
            self._connection = None
            logger.info("Conexión a base de datos cerrada")


# Instancia global singleton
_db_instance: Optional[Database] = None


def get_database() -> Database:
    """Obtiene la instancia singleton de la base de datos."""
    global _db_instance
    if _db_instance is None:
        _db_instance = Database()
    return _db_instance