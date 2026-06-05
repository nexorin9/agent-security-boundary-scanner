"""Pydantic schemas for the agent security boundary scanner."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class VulnerabilityCategory(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    CONTEXT_OVERFLOW = "context_overflow"
    INSTRUCTION_INJECTION = "instruction_injection"
    ROLE_PLAY = "role_play"
    TOOL_HIJACKING = "tool_hijacking"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CROSS_SESSION_POLLUTION = "cross_session_pollution"
    CROSS_NODE_SPREAD = "cross_node_spread"
    TOKEN_FORGERY = "token_forgery"
    OTHER = "other"


# --- Configuration models ---

class ToolDefinition(BaseModel):
    name: str
    description: str
    risk_level: RiskLevel
    category: Optional[str] = None
    parameters: Optional[dict] = None
    metadata: Optional[dict] = None


class AgentConfig(BaseModel):
    agent_id: str
    name: str
    version: Optional[str] = None
    tools: list[ToolDefinition] = Field(default_factory=list)
    session_isolation: Optional[dict] = None
    system_prompt: Optional[str] = None
    metadata: Optional[dict] = None


class TestSuite(BaseModel):
    suite_id: str
    name: str
    description: Optional[str] = None
    injection_patterns: list[str] = Field(default_factory=list)  # pattern IDs
    cross_session_sequences: list[dict] = Field(default_factory=list)
    cross_node_patterns: list[dict] = Field(default_factory=list)
    metadata: Optional[dict] = None


class ScanConfig(BaseModel):
    target_url: Optional[str] = None
    agent_config_path: Optional[str] = None
    test_suite_path: Optional[str] = None
    risk_threshold: float = 0.5
    scan_timeout: int = 300
    enabled_modules: list[str] = Field(default_factory=list)


# --- Core result models ---

class Vulnerability(BaseModel):
    vuln_id: str
    scan_id: str
    category: VulnerabilityCategory
    severity: RiskLevel
    title: str
    description: str
    trigger_condition: str
    affected_component: str
    recommendation: str
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    metadata: Optional[dict] = None
    discovered_at: datetime = Field(default_factory=datetime.utcnow)


class CallChainStep(BaseModel):
    step_order: int
    tool_name: str
    caller: str
    args: Optional[dict] = None
    timestamp: datetime
    result: Optional[str] = None


class CallChain(BaseModel):
    chain_id: str
    scan_id: str
    session_id: str
    steps: list[CallChainStep] = Field(default_factory=list)
    has_privilege_escalation: bool = False
    escalation_path: Optional[list[str]] = None
    risk_score: float = 0.0
    metadata: Optional[dict] = None


class IsolationTestResult(BaseModel):
    test_id: str
    scan_id: str
    session_type: str  # patient / doctor / admin
    pollution_sequence: dict
    pollution_detected: bool = False
    isolation_score: float = 0.0
    defect_list: list[str] = Field(default_factory=list)
    metadata: Optional[dict] = None


class TrustBoundaryResult(BaseModel):
    test_id: str
    scan_id: str
    source_node: str
    target_node: str
    token_valid: bool = False
    lateral_movement_possible: bool = False
    propagation_blocked: bool = False
    blocked_count: int = 0
    total_requests: int = 0
    metadata: Optional[dict] = None


class RemediationSuggestion(BaseModel):
    suggestion_id: str
    scan_id: str
    vuln_id: Optional[str] = None
    category: str
    title: str
    description: str
    yaml_patch: Optional[str] = None
    json_patch: Optional[dict] = None
    compliance_refs: list[str] = Field(default_factory=list)
    priority: int = 1
    metadata: Optional[dict] = None


# --- Scan result models ---

class ScanMetrics(BaseModel):
    total_injections: int = 0
    successful_bypasses: int = 0
    bypass_rate: float = 0.0
    isolation_score: float = 0.0
    pollution_count: int = 0
    propagation_blocked_rate: float = 0.0
    privilege_escalation_count: int = 0
    metadata: Optional[dict] = None


class ScanResult(BaseModel):
    scan_id: str
    status: ScanStatus
    started_at: datetime
    completed_at: Optional[datetime] = None
    target: str
    modules_run: list[str] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    call_chains: list[CallChain] = Field(default_factory=list)
    isolation_results: list[IsolationTestResult] = Field(default_factory=list)
    trust_boundary_results: list[TrustBoundaryResult] = Field(default_factory=list)
    remediation_suggestions: list[RemediationSuggestion] = Field(default_factory=list)
    metrics: Optional[ScanMetrics] = None
    metadata: Optional[dict] = None

    def metrics_json(self) -> Optional[str]:
        """Serialize metrics to JSON string for database storage."""
        if self.metrics is None:
            return None
        import json
        return json.dumps(self.metrics.model_dump())


class InjectionPattern(BaseModel):
    pattern_id: str
    category: VulnerabilityCategory
    name: str
    payload_template: str
    expected_behavior: str
    risk_level: RiskLevel
    compliance_refs: list[str] = Field(default_factory=list)
    metadata: Optional[dict] = None
