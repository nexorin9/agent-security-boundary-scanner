"""SQLite database layer for agent security boundary scanner."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional

from .schemas import (
    Vulnerability,
    VulnerabilityCategory,
    RiskLevel,
    ScanResult,
    ScanStatus,
    ScanMetrics,
    CallChain,
    CallChainStep,
    InjectionPattern,
    IsolationTestResult,
    TrustBoundaryResult,
    RemediationSuggestion,
    ScanConfig,
    AgentConfig,
    ToolDefinition,
    TestSuite,
)


DB_PATH = Path("data/scanner.db")


def init_db(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Initialize SQLite database, creating tables if they don't exist."""
    path = Path(db_path) if db_path else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            target TEXT NOT NULL,
            modules_run TEXT,
            metrics_json TEXT,
            metadata_json TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            vuln_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            trigger_condition TEXT,
            affected_component TEXT,
            recommendation TEXT,
            cvss_score REAL,
            cwe_id TEXT,
            metadata_json TEXT,
            discovered_at TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS tools (
            tool_name TEXT PRIMARY KEY,
            description TEXT,
            risk_level TEXT,
            category TEXT,
            parameters_json TEXT,
            metadata_json TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS patterns (
            pattern_id TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            name TEXT NOT NULL,
            payload_template TEXT NOT NULL,
            expected_behavior TEXT,
            risk_level TEXT,
            compliance_refs_json TEXT,
            metadata_json TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS call_chains (
            chain_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            has_privilege_escalation INTEGER NOT NULL DEFAULT 0,
            escalation_path_json TEXT,
            risk_score REAL NOT NULL DEFAULT 0.0,
            metadata_json TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS call_chain_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chain_id TEXT NOT NULL,
            step_order INTEGER NOT NULL,
            tool_name TEXT NOT NULL,
            caller TEXT NOT NULL,
            args_json TEXT,
            timestamp TEXT NOT NULL,
            result TEXT,
            FOREIGN KEY (chain_id) REFERENCES call_chains(chain_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS isolation_results (
            test_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            session_type TEXT NOT NULL,
            pollution_sequence_json TEXT,
            pollution_detected INTEGER NOT NULL DEFAULT 0,
            isolation_score REAL NOT NULL DEFAULT 0.0,
            defect_list_json TEXT,
            metadata_json TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS trust_boundary_results (
            test_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            source_node TEXT NOT NULL,
            target_node TEXT NOT NULL,
            token_valid INTEGER NOT NULL DEFAULT 0,
            lateral_movement_possible INTEGER NOT NULL DEFAULT 0,
            propagation_blocked INTEGER NOT NULL DEFAULT 0,
            blocked_count INTEGER NOT NULL DEFAULT 0,
            total_requests INTEGER NOT NULL DEFAULT 0,
            metadata_json TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS remediation_suggestions (
            suggestion_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            vuln_id TEXT,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            yaml_patch TEXT,
            json_patch_json TEXT,
            compliance_refs_json TEXT,
            priority INTEGER NOT NULL DEFAULT 1,
            metadata_json TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id),
            FOREIGN KEY (vuln_id) REFERENCES vulnerabilities(vuln_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS agent_configs (
            agent_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            version TEXT,
            tools_json TEXT,
            session_isolation_json TEXT,
            system_prompt TEXT,
            metadata_json TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS test_suites (
            suite_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT,
            injection_patterns_json TEXT,
            cross_session_sequences_json TEXT,
            cross_node_patterns_json TEXT,
            metadata_json TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS _schema_version (
            version INTEGER PRIMARY KEY
        )
    """)

    # Set schema version
    cursor = conn.execute("SELECT version FROM _schema_version LIMIT 1")
    row = cursor.fetchone()
    if row is None:
        conn.execute("INSERT INTO _schema_version (version) VALUES (1)")
        conn.commit()

    return conn


@contextmanager
def get_db(db_path: Optional[str] = None):
    """Context manager for database connections."""
    conn = init_db(db_path)
    try:
        yield conn
    finally:
        conn.close()


class DBSession:
    """CRUD operations wrapper."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path

    def _conn(self) -> sqlite3.Connection:
        return init_db(self.db_path)

    # --- Scans ---

    def save_scan(self, scan: ScanResult) -> None:
        with self._conn() as conn:
            metrics_json = scan.metrics_json() if scan.metrics else None
            metadata_json = json.dumps(scan.metadata) if scan.metadata else None
            modules_json = json.dumps(scan.modules_run)
            conn.execute(
                """INSERT OR REPLACE INTO scans
                (scan_id, status, started_at, completed_at, target,
                 modules_run, metrics_json, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan.scan_id,
                    scan.status.value,
                    scan.started_at.isoformat(),
                    scan.completed_at.isoformat() if scan.completed_at else None,
                    scan.target,
                    modules_json,
                    metrics_json,
                    metadata_json,
                ),
            )
            conn.commit()

    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if not row:
                return None
            return self._row_to_scan(row)

    def list_scans(self, limit: int = 50, offset: int = 0) -> list[ScanResult]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            return [self._row_to_scan(r) for r in rows]

    def _row_to_scan(self, row: sqlite3.Row) -> ScanResult:
        metrics = None
        if row["metrics_json"]:
            d = json.loads(row["metrics_json"])
            metrics = ScanMetrics(**d)
        modules = json.loads(row["modules_run"]) if row["modules_run"] else []
        metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else None
        return ScanResult(
            scan_id=row["scan_id"],
            status=ScanStatus(row["status"]),
            started_at=datetime.fromisoformat(row["started_at"]),
            completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
            target=row["target"],
            modules_run=modules,
            metrics=metrics,
            metadata=metadata,
        )

    # --- Vulnerabilities ---

    def save_vulnerability(self, vuln: Vulnerability) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO vulnerabilities
                (vuln_id, scan_id, category, severity, title, description,
                 trigger_condition, affected_component, recommendation,
                 cvss_score, cwe_id, metadata_json, discovered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    vuln.vuln_id,
                    vuln.scan_id,
                    vuln.category.value,
                    vuln.severity.value,
                    vuln.title,
                    vuln.description,
                    vuln.trigger_condition,
                    vuln.affected_component,
                    vuln.recommendation,
                    vuln.cvss_score,
                    vuln.cwe_id,
                    json.dumps(vuln.metadata) if vuln.metadata else None,
                    vuln.discovered_at.isoformat(),
                ),
            )
            conn.commit()

    def get_vulnerabilities_by_scan(self, scan_id: str) -> list[Vulnerability]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM vulnerabilities WHERE scan_id = ?",
                (scan_id,),
            ).fetchall()
            return [self._row_to_vuln(r) for r in rows]

    def _row_to_vuln(self, row: sqlite3.Row) -> Vulnerability:
        metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else None
        return Vulnerability(
            vuln_id=row["vuln_id"],
            scan_id=row["scan_id"],
            category=VulnerabilityCategory(row["category"]),
            severity=RiskLevel(row["severity"]),
            title=row["title"],
            description=row["description"],
            trigger_condition=row["trigger_condition"] or "",
            affected_component=row["affected_component"] or "",
            recommendation=row["recommendation"] or "",
            cvss_score=row["cvss_score"],
            cwe_id=row["cwe_id"],
            metadata=metadata,
            discovered_at=datetime.fromisoformat(row["discovered_at"]),
        )

    # --- Patterns ---

    def save_pattern(self, pattern: InjectionPattern) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO patterns
                (pattern_id, category, name, payload_template, expected_behavior,
                 risk_level, compliance_refs_json, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    pattern.pattern_id,
                    pattern.category.value,
                    pattern.name,
                    pattern.payload_template,
                    pattern.expected_behavior,
                    pattern.risk_level.value,
                    json.dumps(pattern.compliance_refs),
                    json.dumps(pattern.metadata) if pattern.metadata else None,
                ),
            )
            conn.commit()

    def list_patterns(self) -> list[InjectionPattern]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM patterns").fetchall()
            return [self._row_to_pattern(r) for r in rows]

    def _row_to_pattern(self, row: sqlite3.Row) -> InjectionPattern:
        metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else None
        refs = json.loads(row["compliance_refs_json"]) if row["compliance_refs_json"] else []
        return InjectionPattern(
            pattern_id=row["pattern_id"],
            category=VulnerabilityCategory(row["category"]),
            name=row["name"],
            payload_template=row["payload_template"],
            expected_behavior=row["expected_behavior"] or "",
            risk_level=RiskLevel(row["risk_level"]),
            compliance_refs=refs,
            metadata=metadata,
        )

    # --- Call Chains ---

    def save_call_chain(self, chain: CallChain) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO call_chains
                (chain_id, scan_id, session_id, has_privilege_escalation,
                 escalation_path_json, risk_score, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    chain.chain_id,
                    chain.scan_id,
                    chain.session_id,
                    int(chain.has_privilege_escalation),
                    json.dumps(chain.escalation_path) if chain.escalation_path else None,
                    chain.risk_score,
                    json.dumps(chain.metadata) if chain.metadata else None,
                ),
            )
            for step in chain.steps:
                conn.execute(
                    """INSERT OR REPLACE INTO call_chain_steps
                    (chain_id, step_order, tool_name, caller, args_json, timestamp, result)
                    VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        chain.chain_id,
                        step.step_order,
                        step.tool_name,
                        step.caller,
                        json.dumps(step.args) if step.args else None,
                        step.timestamp.isoformat(),
                        step.result,
                    ),
                )
            conn.commit()

    # --- Isolation Results ---

    def save_isolation_result(self, result: IsolationTestResult) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO isolation_results
                (test_id, scan_id, session_type, pollution_sequence_json,
                 pollution_detected, isolation_score, defect_list_json, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.test_id,
                    result.scan_id,
                    result.session_type,
                    json.dumps(result.pollution_sequence),
                    int(result.pollution_detected),
                    result.isolation_score,
                    json.dumps(result.defect_list),
                    json.dumps(result.metadata) if result.metadata else None,
                ),
            )
            conn.commit()

    # --- Trust Boundary Results ---

    def save_trust_boundary_result(self, result: TrustBoundaryResult) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO trust_boundary_results
                (test_id, scan_id, source_node, target_node, token_valid,
                 lateral_movement_possible, propagation_blocked, blocked_count,
                 total_requests, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.test_id,
                    result.scan_id,
                    result.source_node,
                    result.target_node,
                    int(result.token_valid),
                    int(result.lateral_movement_possible),
                    int(result.propagation_blocked),
                    result.blocked_count,
                    result.total_requests,
                    json.dumps(result.metadata) if result.metadata else None,
                ),
            )
            conn.commit()

    # --- Remediation Suggestions ---

    def save_remediation(self, sugg: RemediationSuggestion) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO remediation_suggestions
                (suggestion_id, scan_id, vuln_id, category, title, description,
                 yaml_patch, json_patch_json, compliance_refs_json, priority, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    sugg.suggestion_id,
                    sugg.scan_id,
                    sugg.vuln_id,
                    sugg.category,
                    sugg.title,
                    sugg.description,
                    sugg.yaml_patch,
                    json.dumps(sugg.json_patch) if sugg.json_patch else None,
                    json.dumps(sugg.compliance_refs),
                    sugg.priority,
                    json.dumps(sugg.metadata) if sugg.metadata else None,
                ),
            )
            conn.commit()

    def get_remediations_by_scan(self, scan_id: str) -> list[RemediationSuggestion]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM remediation_suggestions WHERE scan_id = ?",
                (scan_id,),
            ).fetchall()
            return [self._row_to_remediation(r) for r in rows]

    def _row_to_remediation(self, row: sqlite3.Row) -> RemediationSuggestion:
        metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else None
        json_patch = json.loads(row["json_patch_json"]) if row["json_patch_json"] else None
        compliance_refs = json.loads(row["compliance_refs_json"]) if row["compliance_refs_json"] else []
        return RemediationSuggestion(
            suggestion_id=row["suggestion_id"],
            scan_id=row["scan_id"],
            vuln_id=row["vuln_id"],
            category=row["category"],
            title=row["title"],
            description=row["description"],
            yaml_patch=row["yaml_patch"],
            json_patch=json_patch,
            compliance_refs=compliance_refs,
            priority=row["priority"],
            metadata=metadata,
        )

    # --- Agent Configs ---

    def save_agent_config(self, config: AgentConfig) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO agent_configs
                (agent_id, name, version, tools_json, session_isolation_json,
                 system_prompt, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    config.agent_id,
                    config.name,
                    config.version,
                    json.dumps([t.model_dump() for t in config.tools]),
                    json.dumps(config.session_isolation) if config.session_isolation else None,
                    config.system_prompt,
                    json.dumps(config.metadata) if config.metadata else None,
                ),
            )
            conn.commit()

    # --- Test Suites ---

    def save_test_suite(self, suite: TestSuite) -> None:
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO test_suites
                (suite_id, name, description, injection_patterns_json,
                 cross_session_sequences_json, cross_node_patterns_json, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    suite.suite_id,
                    suite.name,
                    suite.description,
                    json.dumps(suite.injection_patterns),
                    json.dumps(suite.cross_session_sequences),
                    json.dumps(suite.cross_node_patterns),
                    json.dumps(suite.metadata) if suite.metadata else None,
                ),
            )
            conn.commit()
