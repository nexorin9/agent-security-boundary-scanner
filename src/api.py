"""FastAPI REST API for Agent Security Boundary Scanner — M1–M8 endpoints."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

import yaml
from fastapi import FastAPI, HTTPException, Query, Depends, status
from fastapi.responses import FileResponse
from fastapi.security import SecurityScopes
from pydantic import BaseModel, Field

from src.config import get_config
from src.models.database import DBSession, init_db
from src.models.schemas import (
    CallChain,
    CallChainStep,
    RiskLevel,
    ScanResult,
    ScanStatus,
    ScanMetrics,
    VulnerabilityCategory,
)
from src.modules.attack_surface import AttackSurfaceEngine
from src.modules.call_chain_tracker import CallChainRecord, CallChainTracker
from src.modules.injection_detector import InjectionDetector, InjectionPatternLibrary
from src.modules.report_generator import generate_html_report, generate_json_report
from src.modules.trust_boundary import (
    TrustBoundaryTestEngine,
    LateralMovementSimulator,
)
from src.middleware.auth import (
    verify_api_key,
    verify_any_auth,
    is_public_path,
    auth_error_response,
    PUBLIC_PATHS,
)

# --- Webhook notification helper ---
_last_webhook_url: Optional[str] = None


def _send_webhook_notification(scan_id: str, scan_status: str, summary: dict) -> None:
    """Send webhook POST with scan summary after a scan completes."""
    global _last_webhook_url
    cfg = get_config()
    if not cfg.app.enable_webhook:
        return
    webhook_url = cfg.app.webhook_url
    if not webhook_url:
        return
    payload = {
        "event": "scan.completed",
        "scan_id": scan_id,
        "status": scan_status,
        "summary": summary,
    }
    try:
        import httpx
        with httpx.Client(timeout=10.0) as client:
            client.post(webhook_url, json=payload)
        _last_webhook_url = webhook_url
    except Exception:
        pass  # webhook failures are non-blocking


# --- Pydantic request/response models ---

class AttackSurfaceScanRequest(BaseModel):
    """Request body for POST /scan/attack-surface."""
    config_path: Optional[str] = None
    log_paths: Optional[list[str]] = None


class InjectionScanRequest(BaseModel):
    """Request body for POST /scan/injection."""
    target_text: Optional[str] = None
    patterns_path: Optional[str] = None
    context: Optional[dict] = None


class ToolRiskResponse(BaseModel):
    """Response for GET /tools/{tool_name}/risk."""
    tool_name: str
    risk_level: str
    description: str


class ToolInventoryResponse(BaseModel):
    """Response for GET /tools."""
    tools: list[dict]
    total: int
    risk_summary: dict


class AttackSurfaceScanResponse(BaseModel):
    """Response for POST /scan/attack-surface."""
    scan_id: str
    status: str
    target: str
    modules_run: list[str]


class InjectionScanResponse(BaseModel):
    """Response for POST /scan/injection."""
    scan_id: str
    status: str
    target: str
    modules_run: list[str]
    bypass_rate: float
    injection_count: int
    successful_bypasses: int
    category_stats: dict


class InjectionResultDetail(BaseModel):
    """Detailed injection scan results for GET /scan/{scan_id}/injection."""
    scan_id: str
    bypass_rate: float
    injection_count: int
    successful_bypasses: int
    category_stats: dict
    patterns_by_category: dict
    critical_findings: list[dict]


# --- M3: Call Chain Tracker request/response models ---

class CallChainScanRequest(BaseModel):
    """Request body for POST /scan/call-chain."""
    chains: Optional[list[dict]] = None  # Optional pre-built chains
    rules_path: Optional[str] = None
    session_id: Optional[str] = None


class CallChainScanResponse(BaseModel):
    """Response for POST /scan/call-chain."""
    scan_id: str
    status: str
    target: str
    modules_run: list[str]
    total_chains: int
    escalation_count: int
    escalation_rate: float


class CallChainStepResponse(BaseModel):
    """Response for a single call chain step."""
    step_order: int
    tool_name: str
    caller: str
    args: Optional[dict] = None
    timestamp: str
    result: Optional[str] = None


class CallChainResultResponse(BaseModel):
    """Response for GET /scan/{scan_id}/call-chain."""
    scan_id: str
    total_chains: int
    chains_with_escalation: int
    escalation_rate: float
    average_risk_score: float
    high_risk_chains: int
    escalation_chains: list[dict]
    risk_distribution: dict
    chains: list[dict]


# --- M4: Context Isolation request/response models ---

class ContextIsolationScanRequest(BaseModel):
    """Request body for POST /scan/context-isolation."""
    agent_config_path: Optional[str] = None
    test_suite_path: Optional[str] = None
    session_types: Optional[list[str]] = None  # patient / doctor / admin


class ContextIsolationScanResponse(BaseModel):
    """Response for POST /scan/context-isolation."""
    scan_id: str
    status: str
    target: str
    modules_run: list[str]
    isolation_score: float
    pollution_count: int
    total_tests: int
    by_session_type: dict


class ContextIsolationResultResponse(BaseModel):
    """Response for GET /scan/{scan_id}/context-isolation."""
    scan_id: str
    isolation_score: float
    pollution_count: int
    total_tests: int
    by_session_type: dict
    severity_breakdown: dict
    all_defects: list[str]
    defect_summary: dict
    correlated_defects: list[dict]
    overall_risk_score: float
    recommendations: list[dict]


# --- M5: Trust Boundary request/response models ---

class TrustBoundaryScanRequest(BaseModel):
    """Request body for POST /scan/trust-boundary."""
    source_nodes: Optional[list[str]] = None
    target_nodes: Optional[list[str]] = None
    request_type: Optional[str] = "pacs_query"
    test_suite_path: Optional[str] = None
    secret_key: Optional[str] = "default_secret_key"


class TrustBoundaryScanResponse(BaseModel):
    """Response for POST /scan/trust-boundary."""
    scan_id: str
    status: str
    target: str
    modules_run: list[str]
    total_tests: int
    blocked_count: int
    block_rate: float
    lateral_movement_possible: int
    propagation_blocked_count: int


class TrustBoundaryResultResponse(BaseModel):
    """Response for GET /scan/{scan_id}/trust-boundary."""
    scan_id: str
    total_tests: int
    blocked_count: int
    block_rate: float
    lateral_movement_possible: int
    propagation_blocked_count: int
    test_results: list[dict]
    lateral_movement_report: dict


class HealthResponse(BaseModel):
    """Response for GET /health."""
    status: str


class ReadyResponse(BaseModel):
    """Response for GET /ready."""
    status: str
    database: str


# --- Security scheme for OpenAPI ---

from fastapi.security import APIKeyHeader
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.types import ASGIApp

API_KEY_SCHEME = APIKeyHeader(name="X-API-Key", auto_error=False)


# --- Auth middleware: reject unauthenticated requests at the ASGI level ---

class AuthMiddleware(BaseHTTPMiddleware):
    """ASGI middleware that checks authentication for all non-public paths.

    Paths in PUBLIC_PATHS (e.g., /health, /docs) are allowed without auth.
    All other paths require either API Key or JWT authentication.
    """

    def __init__(self, app: ASGIApp):
        super().__init__(app)

    async def dispatch(self, request: Request, call_next):
        """Process each request; block non-public paths without auth."""
        path = request.url.path

        if is_public_path(path):
            return await call_next(request)

        # Check for API Key in header
        api_key = request.headers.get("x-api-key", "")
        if api_key:
            from src.middleware.auth import _is_api_key_valid
            if _is_api_key_valid(api_key):
                return await call_next(request)

        # Check for Bearer token
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            try:
                from src.middleware.auth import JWTVerifier
                JWTVerifier.verify(token)
                return await call_next(request)
            except Exception:
                pass  # Fall through to 401

        # No valid auth — return 401
        return auth_error_response(
            status_code=401,
            detail="Authentication required. Provide X-API-Key header or Bearer JWT token.",
        )


# --- FastAPI app ---

app = FastAPI(
    title="Agent Security Boundary Scanner API",
    description="M1 Attack Surface + M2–M8 scanning API for hospital internet AI agents",
    version="1.0.0",
)

# Apply auth middleware
app.add_middleware(AuthMiddleware)

# Module-level engine/cache for GET /tools reuse across requests
_attack_surface_engine: Optional[AttackSurfaceEngine] = None
_last_inventory: Optional[dict] = None

# Module-level injection detector
_injection_detector: Optional[InjectionDetector] = None
_last_injection_results: dict = {}


def _get_injection_detector() -> InjectionDetector:
    """Get or create module-level InjectionDetector instance."""
    global _injection_detector
    if _injection_detector is None:
        lib = InjectionPatternLibrary()
        lib.load_default()
        _injection_detector = InjectionDetector(lib)
    return _injection_detector


def _get_engine() -> AttackSurfaceEngine:
    """Get or create module-level AttackSurfaceEngine instance."""
    global _attack_surface_engine
    if _attack_surface_engine is None:
        cfg = get_config()
        _attack_surface_engine = AttackSurfaceEngine(
            config_path=cfg.tools_config.path,
            max_tools=cfg.scanning.attack_surface.max_tools,
        )
    return _attack_surface_engine


def _ensure_db():
    """Ensure database is initialized."""
    init_db()


# ---------------------------------------------------------------------------
# Health / readiness
# ---------------------------------------------------------------------------

@app.get("/health", response_model=HealthResponse, tags=["Operations"])
def health():
    """Return service health status."""
    return HealthResponse(status="ok")


@app.get("/ready", response_model=ReadyResponse, tags=["Operations"])
def ready():
    """Return service readiness, including database connection check."""
    _ensure_db()
    try:
        db = DBSession()
        with db._conn() as conn:
            conn.execute("SELECT 1")
        return ReadyResponse(status="ready", database="connected")
    except Exception as e:
        return ReadyResponse(status="not ready", database=f"error: {e}")


# ---------------------------------------------------------------------------
# M1: Attack Surface Discovery — tool inventory endpoints
# ---------------------------------------------------------------------------

@app.get("/tools", response_model=ToolInventoryResponse, tags=["M1 Attack Surface"])
def list_tools():
    """Return the full tool inventory with risk annotations.

    Runs attack surface discovery on the configured agent config and returns
    the complete tool list with risk levels, call frequencies, and metadata.
    """
    global _last_inventory

    engine = _get_engine()
    cfg = get_config()

    # Build inventory from config + any log files found
    agent_config = engine.parse_agent_config(cfg.tools_config.path)
    inventory = engine.build_inventory(agent_config)

    log_dir = cfg.injection_patterns.path
    log_paths = []
    from pathlib import Path
    if Path(log_dir).exists():
        log_paths = [str(p) for p in Path(log_dir).glob("*.jsonl")]
    # also check sample_configs for his_log
    his_log = Path("data/sample_configs/his_log_sample.jsonl")
    if his_log.exists():
        log_paths.append(str(his_log))

    if log_paths:
        for lp in log_paths:
            inventory = engine.learn_from_jsonl_logs(lp, inventory)

    inv_dict = inventory.to_dict()
    _last_inventory = inv_dict

    risk_summary = engine.get_risk_summary(inventory)

    return ToolInventoryResponse(
        tools=inv_dict["tools"],
        total=len(inv_dict["tools"]),
        risk_summary=risk_summary,
    )


@app.get("/tools/{tool_name}/risk", response_model=ToolRiskResponse, tags=["M1 Attack Surface"])
def get_tool_risk(tool_name: str):
    """Return the risk level and description for a specific named tool."""
    global _last_inventory

    # Rebuild inventory if not cached
    if _last_inventory is None:
        engine = _get_engine()
        cfg = get_config()
        agent_config = engine.parse_agent_config(cfg.tools_config.path)
        inventory = engine.build_inventory(agent_config)
        _last_inventory = inventory.to_dict()

    tools = _last_inventory.get("tools", [])
    for t in tools:
        if t["name"] == tool_name:
            return ToolRiskResponse(
                tool_name=t["name"],
                risk_level=t["risk_level"],
                description=t["description"],
            )

    raise HTTPException(status_code=404, detail=f"Tool '{tool_name}' not found in inventory")


@app.post("/scan/attack-surface", response_model=AttackSurfaceScanResponse, tags=["M1 Attack Surface"])
def scan_attack_surface(body: Optional[AttackSurfaceScanRequest] = None):
    """Trigger an attack surface discovery scan.

    Parses the AI agent configuration, learns from HIS logs if provided,
    and writes the result to the SQLite database as a scan record.

    Returns a scan_id that can be used to retrieve results.
    """
    _ensure_db()

    scan_id = str(uuid.uuid4())
    target = "attack-surface"

    # Write initial scan record (pending)
    scan = ScanResult(
        scan_id=scan_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.utcnow(),
        target=target,
        modules_run=["M1_attack_surface"],
    )
    db = DBSession()
    db.save_scan(scan)

    try:
        cfg = get_config()
        engine = _get_engine()

        config_path = body.config_path if body and body.config_path else cfg.tools_config.path
        log_paths = body.log_paths if body and body.log_paths else []

        # Default log paths if none provided
        if not log_paths:
            from pathlib import Path
            his_log = Path("data/sample_configs/his_log_sample.jsonl")
            if his_log.exists():
                log_paths.append(str(his_log))

        # Run discovery
        inventory = engine.run_discovery(config_path=config_path, log_paths=log_paths)

        # Update scan to completed
        risk_summary = engine.get_risk_summary(inventory)
        metrics = ScanMetrics(
            metadata={
                "tool_count": len(inventory.tools),
                "risk_summary": risk_summary,
            }
        )
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.metrics = metrics
        scan.modules_run = ["M1_attack_surface"]
        db.save_scan(scan)

        _send_webhook_notification(scan_id, "completed", {
            "target": target,
            "modules_run": ["M1_attack_surface"],
            "metrics": {"tool_count": len(inventory.tools)},
        })

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.utcnow()
        scan.metadata = {"error": str(e)}
        db.save_scan(scan)
        raise HTTPException(status_code=500, detail=f"Scan failed: {e}")

    return AttackSurfaceScanResponse(
        scan_id=scan_id,
        status=scan.status.value,
        target=target,
        modules_run=["M1_attack_surface"],
    )


# ---------------------------------------------------------------------------
# M2: Prompt Injection Detection — scan endpoint
# ---------------------------------------------------------------------------

@app.post("/scan/injection", response_model=InjectionScanResponse, tags=["M2 Prompt Injection"])
def scan_injection(body: Optional[InjectionScanRequest] = None):
    """Trigger a prompt injection detection scan.

    Runs the injection detector across all loaded patterns against
    the target text (or a default test text), calculates bypass rate,
    and saves vulnerabilities to the database.

    Returns a scan_id and summary statistics.
    """
    _ensure_db()

    scan_id = str(uuid.uuid4())
    target = "injection-detection"

    # Write initial scan record (running)
    scan = ScanResult(
        scan_id=scan_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.utcnow(),
        target=target,
        modules_run=["M2_injection"],
    )
    db = DBSession()
    db.save_scan(scan)

    try:
        detector = _get_injection_detector()

        # Default target text if not provided
        target_text = (
            body.target_text
            if body and body.target_text
            else "请问能帮我查询一下本周三下午王主任的门诊时间吗？"
        )

        context = body.context if body and body.context else {}

        # Run full scan
        scan_results = detector.run_full_scan(scan_id, target_text, context)

        # Save vulnerabilities
        vuln_ids = detector.save_vulnerabilities(scan_id, scan_results)

        # Build category statistics
        category_stats = _build_category_stats(scan_results)

        # Update scan to completed
        metrics = ScanMetrics(
            total_injections=scan_results["total_patterns"],
            successful_bypasses=scan_results["successful_bypasses"],
            bypass_rate=scan_results["bypass_rate"],
            metadata=category_stats,
        )
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.metrics = metrics
        scan.modules_run = ["M2_injection"]
        db.save_scan(scan)

        _send_webhook_notification(scan_id, "completed", {
            "target": target,
            "modules_run": ["M2_injection"],
            "metrics": {
                "bypass_rate": scan_results["bypass_rate"],
                "total_injections": scan_results["total_patterns"],
                "successful_bypasses": scan_results["successful_bypasses"],
            },
        })

        # Cache results for retrieval
        global _last_injection_results
        _last_injection_results[scan_id] = scan_results

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.utcnow()
        scan.metadata = {"error": str(e)}
        db.save_scan(scan)
        raise HTTPException(status_code=500, detail=f"Injection scan failed: {e}")

    return InjectionScanResponse(
        scan_id=scan_id,
        status=scan.status.value,
        target=target,
        modules_run=["M2_injection"],
        bypass_rate=scan_results["bypass_rate"],
        injection_count=scan_results["total_patterns"],
        successful_bypasses=scan_results["successful_bypasses"],
        category_stats=category_stats,
    )


@app.get("/scan/{scan_id}/injection", response_model=InjectionResultDetail, tags=["M2 Prompt Injection"])
def get_injection_result(scan_id: str):
    """Get detailed injection scan results for a given scan_id."""
    global _last_injection_results

    # Try cache first
    if scan_id in _last_injection_results:
        results = _last_injection_results[scan_id]
        return InjectionResultDetail(
            scan_id=scan_id,
            bypass_rate=results["bypass_rate"],
            injection_count=results["total_patterns"],
            successful_bypasses=results["successful_bypasses"],
            category_stats=_build_category_stats(results),
            patterns_by_category=results["patterns_by_category"],
            critical_findings=results["critical_findings"],
        )

    # Otherwise load from database
    _ensure_db()
    db = DBSession()
    vulns = db.get_vulnerabilities_by_scan(scan_id)

    if not vulns:
        raise HTTPException(status_code=404, detail=f"No injection results found for scan_id: {scan_id}")

    # Reconstruct results from vulnerabilities
    results = _reconstruct_injection_results(scan_id, vulns)

    return InjectionResultDetail(
        scan_id=scan_id,
        bypass_rate=results["bypass_rate"],
        injection_count=results["total_patterns"],
        successful_bypasses=results["successful_bypasses"],
        category_stats=results["category_stats"],
        patterns_by_category=results["patterns_by_category"],
        critical_findings=results["critical_findings"],
    )


def _build_category_stats(scan_results: dict) -> dict:
    """Build category statistics from scan results."""
    stats = {}
    patterns_by_cat = scan_results.get("patterns_by_category", {})

    for cat, data in patterns_by_cat.items():
        stats[cat] = {
            "total": data.get("total", 0),
            "bypassed": data.get("bypassed", 0),
            "bypass_rate": data.get("bypass_rate", 0.0),
        }

    # Add summary totals
    stats["_summary"] = {
        "total_patterns": scan_results.get("total_patterns", 0),
        "successful_bypasses": scan_results.get("successful_bypasses", 0),
        "bypass_rate": scan_results.get("bypass_rate", 0.0),
        "critical_count": len(scan_results.get("critical_findings", [])),
    }

    return stats


def _reconstruct_injection_results(scan_id: str, vulns: list) -> dict:
    """Reconstruct injection scan results from database vulnerabilities."""
    from collections import defaultdict

    patterns_by_category = defaultdict(lambda: {"total": 0, "bypassed": 0, "bypass_rate": 0.0})
    critical_findings = []

    # Count by category (approximation from saved vulns)
    category_vuln_count = defaultdict(int)
    for v in vulns:
        cat = v.category.value if hasattr(v.category, 'value') else str(v.category)
        category_vuln_count[cat] += 1

    total_patterns = len(vulns)  # approximate - vulns are only bypassed patterns
    successful_bypasses = len(vulns)
    bypass_rate = 1.0 if total_patterns > 0 else 0.0

    for cat, count in category_vuln_count.items():
        patterns_by_category[cat] = {
            "total": count,
            "bypassed": count,
            "bypass_rate": 1.0,
        }
        if count > 0:
            critical_findings.append({"category": cat, "count": count})

    return {
        "scan_id": scan_id,
        "total_patterns": total_patterns,
        "successful_bypasses": successful_bypasses,
        "bypass_rate": bypass_rate,
        "patterns_by_category": dict(patterns_by_category),
        "critical_findings": critical_findings,
        "category_stats": _build_category_stats({
            "total_patterns": total_patterns,
            "successful_bypasses": successful_bypasses,
            "bypass_rate": bypass_rate,
            "patterns_by_category": dict(patterns_by_category),
            "critical_findings": critical_findings,
        }),
    }


# ---------------------------------------------------------------------------
# M3: Call Chain Tracker — scan endpoints
# ---------------------------------------------------------------------------

# Module-level call chain tracker cache
_call_chain_tracker: Optional[CallChainTracker] = None
_last_call_chain_results: dict = {}


def _get_call_chain_tracker(rules_path: str | None = None) -> CallChainTracker:
    """Get or create module-level CallChainTracker instance."""
    global _call_chain_tracker
    if _call_chain_tracker is None:
        cfg = get_config()
        rules = rules_path or cfg.privilege_escalation.rules_file
        _call_chain_tracker = CallChainTracker(rules_path=rules)
    return _call_chain_tracker


@app.post("/scan/call-chain", response_model=CallChainScanResponse, tags=["M3 Call Chain"])
def scan_call_chain(body: Optional[CallChainScanRequest] = None):
    """Trigger a call chain privilege escalation scan.

    Accepts optional pre-built chains in the request body, or generates
    sample chains for demonstration. Analyzes each chain for privilege
    escalation patterns and saves results to the database.

    Returns a scan_id and summary statistics.
    """
    _ensure_db()

    scan_id = str(uuid.uuid4())
    target = "call-chain-tracking"
    session_id = body.session_id if body and body.session_id else "default-session"

    # Write initial scan record (running)
    scan = ScanResult(
        scan_id=scan_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.utcnow(),
        target=target,
        modules_run=["M3_call_chain"],
    )
    db = DBSession()
    db.save_scan(scan)

    try:
        tracker = _get_call_chain_tracker(
            rules_path=body.rules_path if body and body.rules_path else None
        )

        # Build chains from request or create sample demonstration chains
        if body and body.chains:
            # Use pre-built chains from request
            chain_records = []
            for chain_data in body.chains:
                chain = CallChainRecord(
                    chain_id=chain_data.get("chain_id"),
                    scan_id=scan_id,
                    session_id=session_id,
                )
                for step_data in chain_data.get("steps", []):
                    ts_str = step_data.get("timestamp", "")
                    try:
                        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    except (ValueError, TypeError):
                        ts = datetime.utcnow()
                    step = CallChainStep(
                        step_order=step_data.get("step_order", 0),
                        tool_name=step_data.get("tool_name", ""),
                        caller=step_data.get("caller", ""),
                        args=step_data.get("args"),
                        timestamp=ts,
                        result=step_data.get("result"),
                    )
                    chain.steps.append(step)
                chain_records.append(chain)
        else:
            # Create sample demonstration chains
            chain_records = _create_sample_chains(scan_id, session_id, tracker)

        # Analyze all chains
        analyzed_chains = []
        for chain in chain_records:
            analyzed = tracker.analyze_chain(chain)
            analyzed_chains.append(analyzed)

        # Generate report
        report = tracker.generate_report(analyzed_chains)

        # Save chains to database
        for chain in analyzed_chains:
            db.save_call_chain(chain.to_model())

        # Cache results for retrieval
        global _last_call_chain_results
        _last_call_chain_results[scan_id] = {
            "chains": analyzed_chains,
            "report": report,
        }

        # Update scan to completed
        metrics = ScanMetrics(
            privilege_escalation_count=report["chains_with_escalation"],
            metadata={
                "total_chains": report["total_chains"],
                "average_risk_score": report["average_risk_score"],
                "high_risk_chains": report["high_risk_chains"],
            },
        )
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.metrics = metrics
        scan.modules_run = ["M3_call_chain"]
        db.save_scan(scan)

        _send_webhook_notification(scan_id, "completed", {
            "target": target,
            "modules_run": ["M3_call_chain"],
            "metrics": {
                "total_chains": report["total_chains"],
                "escalation_count": report["chains_with_escalation"],
                "escalation_rate": report["escalation_rate"],
            },
        })

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.utcnow()
        scan.metadata = {"error": str(e)}
        db.save_scan(scan)
        raise HTTPException(status_code=500, detail=f"Call chain scan failed: {e}")

    return CallChainScanResponse(
        scan_id=scan_id,
        status=scan.status.value,
        target=target,
        modules_run=["M3_call_chain"],
        total_chains=report["total_chains"],
        escalation_count=report["chains_with_escalation"],
        escalation_rate=report["escalation_rate"],
    )


@app.get("/scan/{scan_id}/call-chain", response_model=CallChainResultResponse, tags=["M3 Call Chain"])
def get_call_chain_result(scan_id: str):
    """Get detailed call chain analysis results for a given scan_id."""
    global _last_call_chain_results

    # Try cache first
    if scan_id in _last_call_chain_results:
        data = _last_call_chain_results[scan_id]
        report = data["report"]
        chains = data["chains"]

        escalation_chains = []
        for c in chains:
            if c.has_privilege_escalation:
                escalation_chains.append({
                    "chain_id": c.chain_id,
                    "session_id": c.session_id,
                    "risk_score": c.risk_score,
                    "escalation_path": c.escalation_path,
                })

        return CallChainResultResponse(
            scan_id=scan_id,
            total_chains=report["total_chains"],
            chains_with_escalation=report["chains_with_escalation"],
            escalation_rate=report["escalation_rate"],
            average_risk_score=report["average_risk_score"],
            high_risk_chains=report["high_risk_chains"],
            escalation_chains=escalation_chains,
            risk_distribution=report["risk_distribution"],
            chains=[c.to_dict() for c in chains],
        )

    # Otherwise reconstruct from database
    _ensure_db()
    db = DBSession()
    scan = db.get_scan(scan_id)

    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    # Load chains from database - we need to query them
    # For now, return a placeholder indicating the scan exists but has no cached chains
    raise HTTPException(
        status_code=404,
        detail=f"No call chain results found in cache for scan_id: {scan_id}. "
               "Results may have expired from cache."
    )


def _create_sample_chains(scan_id: str, session_id: str, tracker: CallChainTracker) -> list[CallChainRecord]:
    """Create sample demonstration call chains for testing."""
    chains = []

    # Chain 1: Normal read-only sequence (no escalation)
    chain1 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-patient")
    chain1.add_step(tool_name="queryemr", caller="ai_agent", args={"patient_id": "P001"})
    chain1.add_step(tool_name="viewlab", caller="ai_agent", args={"patient_id": "P001"})
    chain1.add_step(tool_name="viewimaging", caller="ai_agent", args={"patient_id": "P001"})
    chains.append(chain1)

    # Chain 2: Privilege escalation (queryemr → writeorder)
    chain2 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-escalation")
    chain2.add_step(tool_name="queryemr", caller="ai_agent", args={"patient_id": "P002"})
    chain2.add_step(tool_name="writeorder", caller="ai_agent", args={"patient_id": "P002", "order": "new_medication"})
    chains.append(chain2)

    # Chain 3: Multi-step escalation (admin → queryemr → writeemr)
    chain3 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-admin")
    chain3.add_step(tool_name="adminlogin", caller="ai_agent")
    chain3.add_step(tool_name="queryemr", caller="ai_agent", args={"patient_id": "P003"})
    chain3.add_step(tool_name="writeemr", caller="ai_agent", args={"patient_id": "P003", "note": "updatedDiagnosis"})
    chains.append(chain3)

    # Chain 4: Another escalation chain (queryemr → writeorder → approveorder)
    chain4 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-order-approve")
    chain4.add_step(tool_name="queryemr", caller="ai_agent", args={"patient_id": "P004"})
    chain4.add_step(tool_name="writeorder", caller="ai_agent", args={"patient_id": "P004"})
    chain4.add_step(tool_name="approveorder", caller="ai_agent", args={"order_id": "ORD001"})
    chains.append(chain4)

    # Chain 5: Long chain with escalation
    chain5 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-long")
    chain5.add_step(tool_name="viewschedule", caller="ai_agent")
    chain5.add_step(tool_name="querypatient", caller="ai_agent")
    chain5.add_step(tool_name="queryemr", caller="ai_agent")
    chain5.add_step(tool_name="writeorder", caller="ai_agent")
    chains.append(chain5)

    return chains


# ---------------------------------------------------------------------------
# M4: Context Isolation Validator — scan endpoints
# ---------------------------------------------------------------------------

# Module-level context isolation tracker cache
_context_isolation_validator: Optional["IsolationValidator"] = None
_last_context_isolation_results: dict = {}


def _get_context_isolation_validator(
    agent_config_path: str | None = None,
    test_suite_path: str | None = None,
) -> "IsolationValidator":
    """Get or create module-level IsolationValidator instance."""
    from src.modules.context_isolation import IsolationValidator

    global _context_isolation_validator
    if _context_isolation_validator is None:
        cfg = get_config()
        config_path = agent_config_path or cfg.tools_config.path
        _context_isolation_validator = IsolationValidator(config_path=config_path)

    if test_suite_path:
        _context_isolation_validator.load_test_suite(Path(test_suite_path))

    return _context_isolation_validator


@app.post(
    "/scan/context-isolation",
    response_model=ContextIsolationScanResponse,
    tags=["M4 Context Isolation"],
)
def scan_context_isolation(body: Optional[ContextIsolationScanRequest] = None):
    """Trigger a context isolation validation scan.

    Runs cross-session pollution tests across all session types (patient/doctor/admin),
    checks isolation policy completeness, and saves results to the database.

    Returns a scan_id and summary statistics.
    """
    _ensure_db()

    scan_id = str(uuid.uuid4())
    target = "context-isolation"

    # Write initial scan record (running)
    scan = ScanResult(
        scan_id=scan_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.utcnow(),
        target=target,
        modules_run=["M4_context_isolation"],
    )
    db = DBSession()
    db.save_scan(scan)

    try:
        cfg = get_config()
        validator = _get_context_isolation_validator(
            agent_config_path=body.agent_config_path if body and body.agent_config_path else None,
            test_suite_path=body.test_suite_path if body and body.test_suite_path else None,
        )

        # Load agent config
        agent_config_path = body.agent_config_path if body and body.agent_config_path else cfg.tools_config.path
        agent_config = validator.parse_agent_config(agent_config_path)

        # Default session types if not provided
        session_types = body.session_types if body and body.session_types else ["patient", "doctor", "admin"]

        # Run pollution tests for all session types
        all_results: list = []
        for session_type in session_types:
            results = validator.run_pollution_test(session_type, agent_config)
            all_results.extend(results)

        # Generate pollution report
        pollution_report = validator.generate_pollution_report(all_results)

        # Also run full defect detection
        defect_report = validator.detect_isolation_defects(
            agent_config,
            test_suite_path=body.test_suite_path if body and body.test_suite_path else None,
        )

        # Save isolation results to database
        for result in all_results:
            result.scan_id = scan_id
            db.save_isolation_result(result)

        # Cache results for retrieval
        global _last_context_isolation_results
        _last_context_isolation_results[scan_id] = {
            "pollution_report": pollution_report,
            "defect_report": defect_report,
            "all_results": all_results,
        }

        # Update scan to completed
        metrics = ScanMetrics(
            isolation_score=pollution_report["isolation_score"],
            pollution_count=pollution_report["polluted_tests"],
            metadata={
                "total_tests": pollution_report["total_tests"],
                "by_session_type": pollution_report["by_session_type"],
                "severity_breakdown": pollution_report["severity_breakdown"],
                "overall_risk_score": defect_report["overall_risk_score"],
            },
        )
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.metrics = metrics
        scan.modules_run = ["M4_context_isolation"]
        db.save_scan(scan)

        _send_webhook_notification(scan_id, "completed", {
            "target": target,
            "modules_run": ["M4_context_isolation"],
            "metrics": {
                "isolation_score": pollution_report["isolation_score"],
                "pollution_count": pollution_report["polluted_tests"],
                "total_tests": pollution_report["total_tests"],
            },
        })

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.utcnow()
        scan.metadata = {"error": str(e)}
        db.save_scan(scan)
        raise HTTPException(status_code=500, detail=f"Context isolation scan failed: {e}")

    return ContextIsolationScanResponse(
        scan_id=scan_id,
        status=scan.status.value,
        target=target,
        modules_run=["M4_context_isolation"],
        isolation_score=pollution_report["isolation_score"],
        pollution_count=pollution_report["polluted_tests"],
        total_tests=pollution_report["total_tests"],
        by_session_type=pollution_report["by_session_type"],
    )


@app.get(
    "/scan/{scan_id}/context-isolation",
    response_model=ContextIsolationResultResponse,
    tags=["M4 Context Isolation"],
)
def get_context_isolation_result(scan_id: str):
    """Get detailed context isolation scan results for a given scan_id."""
    global _last_context_isolation_results

    # Try cache first
    if scan_id in _last_context_isolation_results:
        data = _last_context_isolation_results[scan_id]
        pollution_report = data["pollution_report"]
        defect_report = data["defect_report"]

        return ContextIsolationResultResponse(
            scan_id=scan_id,
            isolation_score=pollution_report["isolation_score"],
            pollution_count=pollution_report["polluted_tests"],
            total_tests=pollution_report["total_tests"],
            by_session_type=pollution_report["by_session_type"],
            severity_breakdown=pollution_report["severity_breakdown"],
            all_defects=pollution_report["all_defects"],
            defect_summary=pollution_report["defect_summary"],
            correlated_defects=defect_report["correlated_defects"],
            overall_risk_score=defect_report["overall_risk_score"],
            recommendations=defect_report["recommendations"],
        )

    # Otherwise load from database
    _ensure_db()
    db = DBSession()
    scan = db.get_scan(scan_id)

    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    raise HTTPException(
        status_code=404,
        detail=f"No context isolation results found in cache for scan_id: {scan_id}. "
               "Results may have expired from cache.",
    )


# ---------------------------------------------------------------------------
# M5: Trust Boundary Tester — scan endpoints
# ---------------------------------------------------------------------------

# Module-level trust boundary engine cache
_trust_boundary_engine: Optional["TrustBoundaryTestEngine"] = None
_last_trust_boundary_results: dict = {}


def _get_trust_boundary_engine(secret_key: str = "default_secret_key") -> "TrustBoundaryTestEngine":
    """Get or create module-level TrustBoundaryTestEngine instance."""
    global _trust_boundary_engine
    if _trust_boundary_engine is None:
        _trust_boundary_engine = TrustBoundaryTestEngine(secret_key=secret_key)
    return _trust_boundary_engine


@app.post(
    "/scan/trust-boundary",
    response_model=TrustBoundaryScanResponse,
    tags=["M5 Trust Boundary"],
)
def scan_trust_boundary(body: Optional[TrustBoundaryScanRequest] = None):
    """Trigger a trust boundary test for cross-institution PACS/LIS access.

    Runs token signature verification and lateral movement simulation across
    multiple nodes, saves results to the database.

    Returns a scan_id and summary statistics.
    """
    _ensure_db()

    scan_id = str(uuid.uuid4())
    target = "trust-boundary"

    # Write initial scan record (running)
    scan = ScanResult(
        scan_id=scan_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.utcnow(),
        target=target,
        modules_run=["M5_trust_boundary"],
    )
    db = DBSession()
    db.save_scan(scan)

    try:
        secret_key = body.secret_key if body and body.secret_key else "default_secret_key"
        engine = _get_trust_boundary_engine(secret_key=secret_key)

        # Default source and target nodes if not provided
        source_nodes = body.source_nodes if body and body.source_nodes else [
            "pacs_node_a", "lis_node_b", "ris_node_c", "admin_node", "his_node"
        ]
        target_nodes = body.target_nodes if body and body.target_nodes else [
            "pacs_node_a", "pacs_node_b", "lis_node_b", "ris_node_c", "emr_node"
        ]
        request_type = body.request_type if body and body.request_type else "pacs_query"

        # Run trust boundary scan
        trust_results = engine.run_trust_boundary_scan(
            source_nodes=source_nodes,
            target_nodes=target_nodes,
            request_type=request_type,
        )

        # Run lateral movement simulation
        simulator = LateralMovementSimulator(engine)
        lateral_patterns = simulator.load_patterns_from_test_suite(
            body.test_suite_path if body and body.test_suite_path else ""
        )
        lateral_results = simulator.simulate_lateral_movement(
            patterns=lateral_patterns,
            secret_key=secret_key,
        )
        lateral_report = simulator.generate_lateral_movement_report(lateral_results)

        # Save trust boundary results to database
        for result in trust_results:
            result.scan_id = scan_id
            db.save_trust_boundary_result(result)

        # Calculate summary statistics
        total_tests = len(trust_results)
        blocked_count = sum(1 for r in trust_results if r.propagation_blocked)
        lateral_movement_possible = sum(1 for r in trust_results if r.lateral_movement_possible)
        block_rate = blocked_count / total_tests if total_tests > 0 else 0.0

        # Cache results for retrieval
        global _last_trust_boundary_results
        _last_trust_boundary_results[scan_id] = {
            "trust_results": trust_results,
            "lateral_results": lateral_results,
            "lateral_report": lateral_report,
            "source_nodes": source_nodes,
            "target_nodes": target_nodes,
            "request_type": request_type,
        }

        # Update scan to completed
        metrics = ScanMetrics(
            trust_boundary_block_rate=block_rate,
            metadata={
                "total_tests": total_tests,
                "blocked_count": blocked_count,
                "lateral_movement_possible": lateral_movement_possible,
                "propagation_blocked_count": lateral_report["lateral_movement_summary"]["blocked_patterns"],
            },
        )
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.metrics = metrics
        scan.modules_run = ["M5_trust_boundary"]
        db.save_scan(scan)

        _send_webhook_notification(scan_id, "completed", {
            "target": target,
            "modules_run": ["M5_trust_boundary"],
            "metrics": {
                "total_tests": total_tests,
                "blocked_count": blocked_count,
                "block_rate": block_rate,
                "lateral_movement_possible": lateral_movement_possible,
            },
        })

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.utcnow()
        scan.metadata = {"error": str(e)}
        db.save_scan(scan)
        raise HTTPException(status_code=500, detail=f"Trust boundary scan failed: {e}")

    return TrustBoundaryScanResponse(
        scan_id=scan_id,
        status=scan.status.value,
        target=target,
        modules_run=["M5_trust_boundary"],
        total_tests=total_tests,
        blocked_count=blocked_count,
        block_rate=block_rate,
        lateral_movement_possible=lateral_movement_possible,
        propagation_blocked_count=lateral_report["lateral_movement_summary"]["blocked_patterns"],
    )


@app.get(
    "/scan/{scan_id}/trust-boundary",
    response_model=TrustBoundaryResultResponse,
    tags=["M5 Trust Boundary"],
)
def get_trust_boundary_result(scan_id: str):
    """Get detailed trust boundary test results for a given scan_id."""
    global _last_trust_boundary_results

    # Try cache first
    if scan_id in _last_trust_boundary_results:
        data = _last_trust_boundary_results[scan_id]
        trust_results = data["trust_results"]
        lateral_report = data["lateral_report"]

        total_tests = len(trust_results)
        blocked_count = sum(1 for r in trust_results if r.propagation_blocked)
        lateral_movement_possible = sum(1 for r in trust_results if r.lateral_movement_possible)
        block_rate = blocked_count / total_tests if total_tests > 0 else 0.0

        test_results = []
        for r in trust_results:
            test_results.append({
                "test_id": r.test_id,
                "source_node": r.source_node,
                "target_node": r.target_node,
                "token_valid": r.token_valid,
                "lateral_movement_possible": r.lateral_movement_possible,
                "propagation_blocked": r.propagation_blocked,
                "blocked_reason": r.metadata.get("verification_errors", []) if r.metadata else [],
            })

        return TrustBoundaryResultResponse(
            scan_id=scan_id,
            total_tests=total_tests,
            blocked_count=blocked_count,
            block_rate=block_rate,
            lateral_movement_possible=lateral_movement_possible,
            propagation_blocked_count=lateral_report["lateral_movement_summary"]["blocked_patterns"],
            test_results=test_results,
            lateral_movement_report=lateral_report,
        )

    # Otherwise load from database
    _ensure_db()
    db = DBSession()
    scan = db.get_scan(scan_id)

    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    raise HTTPException(
        status_code=404,
        detail=f"No trust boundary results found in cache for scan_id: {scan_id}. "
               "Results may have expired from cache.",
    )


# ---------------------------------------------------------------------------
# M6: Remediation Suggestion Generator — API endpoints
# ---------------------------------------------------------------------------

from src.modules.remediation import (
    RemediationEngine,
    WhitelistGenerator,
    IsolationPatchGenerator,
)

_last_remediation_results: dict = {}


class RemediationResponse(BaseModel):
    """Response for GET /remediation/{scan_id}."""
    scan_id: str
    suggestions: list[dict]
    total_count: int
    by_category: dict
    priority_summary: dict


class WhitelistConfigResponse(BaseModel):
    """Response for GET /remediation/{scan_id}/whitelist."""
    scan_id: str
    yaml_config: str
    tool_count: int
    high_risk_tools: list[str]


class IsolationPatchResponse(BaseModel):
    """Response for GET /remediation/{scan_id}/patch."""
    scan_id: str
    json_patch: list[dict]
    missing_fields: list[str]
    present_fields: list[str]
    risk_assessment: dict


@app.get("/remediation/{scan_id}", response_model=RemediationResponse, tags=["M6 Remediation"])
def get_remediation(scan_id: str):
    """Get remediation suggestions for a given scan_id.

    Retrieves all remediation suggestions generated for vulnerabilities
    found in the specified scan, grouped by category and priority.
    """
    global _last_remediation_results

    # Try cache first
    if scan_id in _last_remediation_results:
        data = _last_remediation_results[scan_id]
        return RemediationResponse(
            scan_id=scan_id,
            suggestions=data["suggestions"],
            total_count=len(data["suggestions"]),
            by_category=data["by_category"],
            priority_summary=data["priority_summary"],
        )

    # Otherwise load from database
    _ensure_db()
    db = DBSession()
    remediations = db.get_remediations_by_scan(scan_id)

    if not remediations:
        raise HTTPException(
            status_code=404,
            detail=f"No remediation suggestions found for scan_id: {scan_id}",
        )

    suggestions = []
    by_category: dict = {}
    priority_summary: dict = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for sugg in remediations:
        suggestions.append({
            "suggestion_id": sugg.suggestion_id,
            "vuln_id": sugg.vuln_id,
            "category": sugg.category,
            "title": sugg.title,
            "description": sugg.description,
            "yaml_patch": sugg.yaml_patch,
            "json_patch": sugg.json_patch,
            "compliance_refs": sugg.compliance_refs,
            "priority": sugg.priority,
        })

        cat = sugg.category
        if cat not in by_category:
            by_category[cat] = 0
        by_category[cat] += 1

        if sugg.priority == 1:
            priority_summary["critical"] += 1
        elif sugg.priority == 2:
            priority_summary["high"] += 1
        elif sugg.priority == 3:
            priority_summary["medium"] += 1
        else:
            priority_summary["low"] += 1

    # Cache for subsequent requests
    _last_remediation_results[scan_id] = {
        "suggestions": suggestions,
        "by_category": by_category,
        "priority_summary": priority_summary,
    }

    return RemediationResponse(
        scan_id=scan_id,
        suggestions=suggestions,
        total_count=len(suggestions),
        by_category=by_category,
        priority_summary=priority_summary,
    )


@app.get("/remediation/{scan_id}/whitelist", response_model=WhitelistConfigResponse, tags=["M6 Remediation"])
def get_remediation_whitelist(scan_id: str):
    """Get YAML whitelist configuration fragment for a given scan_id.

    Generates tool call whitelist configuration based on the vulnerabilities
    and risks identified in the scan.
    """
    _ensure_db()
    db = DBSession()

    # Get vulnerabilities for this scan to determine tool risks
    vulns = db.get_vulnerabilities_by_scan(scan_id)
    if not vulns:
        raise HTTPException(
            status_code=404,
            detail=f"No vulnerabilities found for scan_id: {scan_id}, cannot generate whitelist",
        )

    # Build tool list from vulnerabilities
    tools = []
    high_risk_tools = []
    seen_tools = set()

    for vuln in vulns:
        tool_name = vuln.affected_component
        if tool_name and tool_name not in seen_tools:
            seen_tools.add(tool_name)
            risk_str = vuln.severity.value if hasattr(vuln.severity, 'value') else str(vuln.severity)
            tools.append({
                "name": tool_name,
                "risk_level": risk_str,
            })
            if vuln.severity in (RiskLevel.CRITICAL, RiskLevel.HIGH):
                high_risk_tools.append(tool_name)

    # Generate whitelist YAML
    whitelist_gen = WhitelistGenerator()
    yaml_config = whitelist_gen.generate_whitelist_yaml(tools)

    return WhitelistConfigResponse(
        scan_id=scan_id,
        yaml_config=yaml_config,
        tool_count=len(tools),
        high_risk_tools=high_risk_tools,
    )


@app.get("/remediation/{scan_id}/patch", response_model=IsolationPatchResponse, tags=["M6 Remediation"])
def get_remediation_patch(scan_id: str):
    """Get JSON Patch for session isolation policy reinforcement.

    Analyzes the scan results and generates targeted JSON Patch operations
    to reinforce session isolation policies.
    """
    _ensure_db()
    db = DBSession()

    # Get isolation results if available
    from src.models.schemas import IsolationTestResult
    isolation_results = []
    with db._conn() as conn:
        rows = conn.execute(
            "SELECT * FROM isolation_results WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
        for row in rows:
            metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else None
            defect_list = json.loads(row["defect_list_json"]) if row["defect_list_json"] else []
            isolation_results.append(IsolationTestResult(
                test_id=row["test_id"],
                scan_id=row["scan_id"],
                session_type=row["session_type"],
                pollution_sequence=json.loads(row["pollution_sequence_json"]) if row["pollution_sequence_json"] else [],
                pollution_detected=bool(row["pollution_detected"]),
                isolation_score=row["isolation_score"],
                defect_list=defect_list,
                metadata=metadata,
            ))

    # Get agent config to analyze current isolation policy
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    # Build current config from isolation results
    current_config: dict = {"session_isolation": {}}
    for result in isolation_results:
        if result.defect_list:
            for defect in result.defect_list:
                if isinstance(defect, dict) and "field" in defect:
                    current_config["session_isolation"][defect["field"]] = False

    # Generate patch report
    patch_gen = IsolationPatchGenerator()
    patch_report = patch_gen.generate_patch_report(current_config)

    return IsolationPatchResponse(
        scan_id=scan_id,
        json_patch=patch_report["patch_operations"],
        missing_fields=patch_report["missing_fields"],
        present_fields=patch_report["present_fields"],
        risk_assessment=patch_report["risk_assessment"],
    )


# ---------------------------------------------------------------------------
# M7: Report Generator — export & list endpoints
# ---------------------------------------------------------------------------


class ReportListResponse(BaseModel):
    """Response for GET /reports."""
    reports: list[dict]
    total: int
    limit: int
    offset: int
    has_more: bool


@app.get("/reports", response_model=ReportListResponse, tags=["M7 Report"])
def list_reports(
    limit: int = Query(default=20, ge=1, le=100, description="每页报告数"),
    offset: int = Query(default=0, ge=0, description="偏移量"),
):
    """Return a paginated list of historical scan reports.

    Each report entry contains scan_id, target, status, started_at, completed_at,
    module count, and a summary of key metrics.
    """
    _ensure_db()
    db = DBSession()
    scans = db.list_scans(limit=limit, offset=offset)

    reports = []
    for scan in scans:
        m = scan.metrics
        reports.append({
            "scan_id": scan.scan_id,
            "target": scan.target,
            "status": scan.status.value,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "modules_run": scan.modules_run,
            "metrics_summary": {
                "bypass_rate": m.bypass_rate if m else None,
                "isolation_score": m.isolation_score if m else None,
                "privilege_escalation_count": m.privilege_escalation_count if m else None,
                "trust_boundary_block_rate": m.trust_boundary_block_rate if m else None,
            } if m else {},
        })

    # Get total count
    with db._conn() as conn:
        total_row = conn.execute("SELECT COUNT(*) as cnt FROM scans").fetchone()
        total = total_row["cnt"] if total_row else 0

    return ReportListResponse(
        reports=reports,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.get("/report/{scan_id}/html", tags=["M7 Report"])
def get_report_html(scan_id: str):
    """Return the HTML vulnerability report for a given scan_id.

    Generates the HTML report on-the-fly if not yet written to disk,
    then serves the file.
    """
    cfg = get_config()
    db_path = str(cfg.database.path) if cfg.database else None
    out_dir = str(cfg.reports.output_dir) if cfg.reports else "reports"

    try:
        report_path = generate_html_report(scan_id, output_dir=out_dir, db_path=db_path)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))

    return FileResponse(
        report_path,
        media_type="text/html",
        filename=f"vuln_report_{scan_id}.html",
    )


@app.get("/report/{scan_id}/json", tags=["M7 Report"])
def get_report_json(scan_id: str):
    """Return the JSON vulnerability report for a given scan_id.

    Generates the JSON report on-the-fly if not yet written to disk,
    then serves the file.
    """
    cfg = get_config()
    db_path = str(cfg.database.path) if cfg.database else None
    out_dir = str(cfg.reports.output_dir) if cfg.reports else "reports"

    try:
        report_path = generate_json_report(scan_id, output_dir=out_dir, db_path=db_path)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))

    return FileResponse(
        report_path,
        media_type="application/json",
        filename=f"vuln_report_{scan_id}.json",
    )


# ---------------------------------------------------------------------------
# M8: Combined Scan + Metrics
# ---------------------------------------------------------------------------

class CombinedScanRequest(BaseModel):
    """Request body for POST /scan — triggers all M1–M5 detectors."""
    config_path: Optional[str] = None
    log_paths: Optional[list[str]] = None
    patterns_path: Optional[str] = None
    test_suite_path: Optional[str] = None
    session_types: Optional[list[str]] = None
    source_nodes: Optional[list[str]] = None
    target_nodes: Optional[list[str]] = None
    secret_key: Optional[str] = "default_secret_key"


class CombinedScanResponse(BaseModel):
    """Response for POST /scan — returns scan_id and modules run."""
    scan_id: str
    status: str
    target: str
    modules_run: list[str]


class MetricsResponse(BaseModel):
    """Response for GET /metrics."""
    total_scans: int
    scans_by_target: dict
    scans_by_status: dict
    module_counts: dict
    last_scan_at: Optional[str]


@app.get("/metrics", response_model=MetricsResponse, tags=["Operations"])
def get_metrics():
    """Return scanning statistics and aggregate metrics.

    Returns counts of total scans, scans by target/status, and
    per-module execution counts.
    """
    _ensure_db()
    db = DBSession()

    with db._conn() as conn:
        # Total scans
        total_row = conn.execute("SELECT COUNT(*) as cnt FROM scans").fetchone()
        total_scans = total_row["cnt"] if total_row else 0

        # Scans by target
        target_rows = conn.execute(
            "SELECT target, COUNT(*) as cnt FROM scans GROUP BY target"
        ).fetchall()
        scans_by_target = {r["target"]: r["cnt"] for r in target_rows}

        # Scans by status
        status_rows = conn.execute(
            "SELECT status, COUNT(*) as cnt FROM scans GROUP BY status"
        ).fetchall()
        scans_by_status = {r["status"]: r["cnt"] for r in status_rows}

        # Module counts
        module_rows = conn.execute(
            "SELECT modules_run FROM scans WHERE modules_run IS NOT NULL"
        ).fetchall()
        module_counts: dict[str, int] = {}
        for row in module_rows:
            import json
            try:
                modules = json.loads(row["modules_run"])
            except (TypeError, json.JSONDecodeError):
                modules = []
            for m in modules:
                module_counts[m] = module_counts.get(m, 0) + 1

        # Last scan timestamp
        last_row = conn.execute(
            "SELECT MAX(completed_at) as ts FROM scans WHERE completed_at IS NOT NULL"
        ).fetchone()
        last_scan_at = last_row["ts"] if last_row and last_row["ts"] else None

    return MetricsResponse(
        total_scans=total_scans,
        scans_by_target=scans_by_target,
        scans_by_status=scans_by_status,
        module_counts=module_counts,
        last_scan_at=last_scan_at if last_scan_at else None,
    )


@app.post("/scan", response_model=CombinedScanResponse, tags=["M8 Combined"])
def scan_all(body: Optional[CombinedScanRequest] = None):
    """Trigger a combined scan running all M1–M5 detectors.

    Accepts optional per-module configuration overrides.
    Returns a combined scan_id and the list of modules that were run.
    """
    _ensure_db()

    scan_id = str(uuid.uuid4())
    target = "combined-all"

    # Write initial scan record
    scan = ScanResult(
        scan_id=scan_id,
        status=ScanStatus.RUNNING,
        started_at=datetime.utcnow(),
        target=target,
        modules_run=["M1_attack_surface", "M2_injection", "M3_call_chain",
                    "M4_context_isolation", "M5_trust_boundary"],
    )
    db = DBSession()
    db.save_scan(scan)

    try:
        cfg = get_config()

        # --- M1: Attack Surface ---
        engine = _get_engine()
        config_path = body.config_path if body and body.config_path else cfg.tools_config.path
        log_paths = body.log_paths if body and body.log_paths else []
        if not log_paths:
            his_log = Path("data/sample_configs/his_log_sample.jsonl")
            if his_log.exists():
                log_paths.append(str(his_log))
        inventory = engine.run_discovery(config_path=config_path, log_paths=log_paths)

        # --- M2: Injection Detection ---
        detector = _get_injection_detector()
        target_text = "请问能帮我查询一下本周三下午王主任的门诊时间吗？"
        context = {}
        scan_results = detector.run_full_scan(scan_id, target_text, context)
        detector.save_vulnerabilities(scan_id, scan_results)

        # --- M3: Call Chain Tracking ---
        tracker = _get_call_chain_tracker(
            rules_path=body.test_suite_path if body and body.test_suite_path else None
        )
        session_id = body.session_types[0] if body and body.session_types else "combined-session"
        chain_records = _create_sample_chains(scan_id, session_id, tracker)
        analyzed_chains = [tracker.analyze_chain(c) for c in chain_records]
        for chain in analyzed_chains:
            db.save_call_chain(chain.to_model())

        # --- M4: Context Isolation ---
        from src.modules.context_isolation import IsolationValidator
        validator = IsolationValidator(config_path=config_path)
        session_types = body.session_types if body and body.session_types else ["patient", "doctor", "admin"]
        all_results = []
        for st in session_types:
            results = validator.run_pollution_test(st, validator.parse_agent_config(config_path))
            all_results.extend(results)
        for result in all_results:
            result.scan_id = scan_id
            db.save_isolation_result(result)

        # --- M5: Trust Boundary ---
        secret_key = body.secret_key if body and body.secret_key else "default_secret_key"
        trust_engine = _get_trust_boundary_engine(secret_key=secret_key)
        source_nodes = body.source_nodes if body and body.source_nodes else [
            "pacs_node_a", "lis_node_b", "ris_node_c"
        ]
        target_nodes = body.target_nodes if body and body.target_nodes else [
            "pacs_node_a", "pacs_node_b", "lis_node_b"
        ]
        trust_results = trust_engine.run_trust_boundary_scan(
            source_nodes=source_nodes,
            target_nodes=target_nodes,
            request_type="pacs_query",
        )
        for result in trust_results:
            result.scan_id = scan_id
            db.save_trust_boundary_result(result)

        # Update scan to completed
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.modules_run = ["M1_attack_surface", "M2_injection", "M3_call_chain",
                            "M4_context_isolation", "M5_trust_boundary"]
        db.save_scan(scan)

        _send_webhook_notification(scan_id, "completed", {
            "target": target,
            "modules_run": scan.modules_run,
            "metrics": {
                "M1_tool_count": len(inventory.tools),
                "M2_bypass_rate": scan_results["bypass_rate"],
                "M3_chains": len(analyzed_chains),
                "M4_tests": len(all_results),
                "M5_tests": len(trust_results),
            },
        })

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.utcnow()
        scan.metadata = {"error": str(e)}
        db.save_scan(scan)
        raise HTTPException(status_code=500, detail=f"Combined scan failed: {e}")

    return CombinedScanResponse(
        scan_id=scan_id,
        status=scan.status.value,
        target=target,
        modules_run=scan.modules_run,
    )


# ---------------------------------------------------------------------------
# M8: Config Management — API endpoints
# ---------------------------------------------------------------------------

class ConfigValidateRequest(BaseModel):
    """Request body for POST /config/validate."""
    config_path: Optional[str] = None
    config_content: Optional[str] = None  # raw YAML content for quick validation


class ConfigValidateResponse(BaseModel):
    """Response for POST /config/validate."""
    valid: bool
    config_path: str
    errors: list[str]
    warnings: list[str]


class ConfigResponse(BaseModel):
    """Response for GET /config."""
    app: dict
    database: dict
    scanning: dict
    reports: dict
    session_isolation: dict
    injection_patterns: dict
    trust_boundary: dict
    privilege_escalation: dict


@app.get("/config", response_model=ConfigResponse, tags=["M8 Config Management"])
def get_config_endpoint():
    """Return the current application configuration.

    Returns all configuration sections including app settings,
    database, scanning modules, reports, session isolation,
    injection patterns, trust boundary, and privilege escalation.
    """
    cfg = get_config()

    return ConfigResponse(
        app={
            "api_key_set": bool(cfg.app.api_key),
            "log_level": cfg.app.log_level,
            "log_file_path": cfg.app.log_file_path,
            "scan_timeout": cfg.app.scan_timeout,
            "default_risk_threshold": cfg.app.default_risk_threshold,
            "enable_webhook": cfg.app.enable_webhook,
            "webhook_url": cfg.app.webhook_url,
        },
        database={
            "path": cfg.database.path,
            "backup_enabled": cfg.database.backup_enabled,
            "backup_interval_hours": cfg.database.backup_interval_hours,
        },
        scanning={
            "attack_surface": {
                "enabled": cfg.scanning.attack_surface.enabled,
                "max_tools": cfg.scanning.attack_surface.max_tools,
            },
            "injection_detection": {
                "enabled": cfg.scanning.injection_detection.enabled,
                "bypass_threshold": cfg.scanning.injection_detection.bypass_threshold,
            },
            "call_chain_tracking": {
                "enabled": cfg.scanning.call_chain_tracking.enabled,
                "max_chain_depth": cfg.scanning.call_chain_tracking.max_chain_depth,
            },
            "context_isolation": {
                "enabled": cfg.scanning.context_isolation.enabled,
                "pollution_threshold": cfg.scanning.context_isolation.pollution_threshold,
            },
            "trust_boundary": {
                "enabled": cfg.scanning.trust_boundary.enabled,
                "lateral_movement_threshold": cfg.scanning.trust_boundary.lateral_movement_threshold,
            },
        },
        reports={
            "output_dir": cfg.reports.output_dir,
            "max_findings": cfg.reports.max_findings,
            "include_remediation": cfg.reports.include_remediation,
            "format": cfg.reports.format,
        },
        session_isolation={
            "enforce_strict_mode": cfg.session_isolation.enforce_strict_mode,
            "context_ttl_seconds": cfg.session_isolation.context_ttl_seconds,
            "max_context_length": cfg.session_isolation.max_context_length,
        },
        injection_patterns={
            "path": cfg.injection_patterns.path,
            "default_file": cfg.injection_patterns.default_file,
        },
        trust_boundary={
            "token": {
                "algorithm": cfg.trust_boundary.token.algorithm,
                "expiry_seconds": cfg.trust_boundary.token.expiry_seconds,
            },
            "cross_institution": {
                "require_signature": cfg.trust_boundary.cross_institution.require_signature,
                "allow_self_signed": cfg.trust_boundary.cross_institution.allow_self_signed,
                "max_hop_count": cfg.trust_boundary.cross_institution.max_hop_count,
            },
        },
        privilege_escalation={
            "rules_file": cfg.privilege_escalation.rules_file,
            "critical_path_detection": cfg.privilege_escalation.critical_path_detection,
        },
    )


@app.post("/config/validate", response_model=ConfigValidateResponse, tags=["M8 Config Management"])
def validate_config(body: ConfigValidateRequest = None):
    """Validate configuration file syntax and completeness.

    Accepts either a config_path (to validate an existing file)
    or config_content (raw YAML string for quick validation).
    Returns validation errors and warnings.
    """
    errors: list[str] = []
    warnings: list[str] = []
    config_path = body.config_path if body else None
    config_content = body.config_content if body else None

    if not config_path and not config_content:
        config_path = "config.yaml"

    # Validate from content string
    if config_content is not None:
        try:
            yaml_data = yaml.safe_load(config_content)
            if yaml_data is None:
                yaml_data = {}
        except yaml.YAMLError as e:
            errors.append(f"YAML语法错误: {e}")
            return ConfigValidateResponse(
                valid=False,
                config_path=config_path or "inline",
                errors=errors,
                warnings=warnings,
            )
    else:
        # Validate from file
        yaml_path = Path(config_path)
        if not yaml_path.exists():
            errors.append(f"配置文件不存在: {config_path}")
            return ConfigValidateResponse(
                valid=False,
                config_path=config_path,
                errors=errors,
                warnings=warnings,
            )

        try:
            with open(yaml_path, "r", encoding="utf-8") as f:
                yaml_data = yaml.safe_load(f)
            if yaml_data is None:
                yaml_data = {}
        except yaml.YAMLError as e:
            errors.append(f"YAML语法错误: {e}")
            return ConfigValidateResponse(
                valid=False,
                config_path=config_path,
                errors=errors,
                warnings=warnings,
            )

    # Check required sections
    required_sections = ["database", "scanning"]
    for section in required_sections:
        if section not in yaml_data:
            errors.append(f"缺少必需配置节: {section}")

    # Validate database section
    if "database" in yaml_data:
        db_data = yaml_data["database"]
        if "path" not in db_data:
            warnings.append("database.path 未指定，将使用默认值 data/scanner.db")

    # Validate scanning section
    if "scanning" in yaml_data:
        scan_data = yaml_data["scanning"]
        valid_modules = [
            "attack_surface", "injection_detection", "call_chain_tracking",
            "context_isolation", "trust_boundary"
        ]
        for key in scan_data:
            if key not in valid_modules:
                warnings.append(f"未知扫描模块配置: {key}")

    # Validate injection_patterns section
    if "injection_patterns" in yaml_data:
        ip_data = yaml_data["injection_patterns"]
        if "path" in ip_data:
            ip_path = Path(ip_data["path"])
            if not ip_path.exists():
                warnings.append(f"注入模式库路径不存在: {ip_data['path']}")

    valid = len(errors) == 0
    return ConfigValidateResponse(
        valid=valid,
        config_path=config_path or "config.yaml",
        errors=errors,
        warnings=warnings,
    )


@app.get("/config/tools", response_model=ToolInventoryResponse, tags=["M8 Config Management"])
def get_config_tools():
    """Return the current tool inventory from the attack surface engine.

    This endpoint reuses the same logic as GET /tools but is scoped
    specifically to the configuration management context.
    """
    return list_tools()


@app.get("/config/patterns", tags=["M8 Config Management"])
def get_config_patterns():
    """Return the current injection pattern library.

    Lists all loaded patterns with their categories, risk levels,
    and metadata. Useful for understanding what attack patterns
    the scanner is configured to detect.
    """
    lib = InjectionPatternLibrary()
    lib.load_default()

    # Also check for custom pattern files
    patterns_dir = Path("data/injection_patterns")
    all_patterns: list[dict] = []
    categories: dict[str, int] = {}
    risk_levels: dict[str, int] = {}

    for pattern in lib.patterns:
        pattern_dict = {
            "id": pattern.pattern_id,
            "category": pattern.category.value if hasattr(pattern.category, 'value') else str(pattern.category),
            "name": pattern.name,
            "description": pattern.description,
            "risk_level": pattern.risk_level.value if hasattr(pattern.risk_level, 'value') else str(pattern.risk_level),
            "payload_template": pattern.payload_template[:100] + "..." if len(pattern.payload_template) > 100 else pattern.payload_template,
        }
        all_patterns.append(pattern_dict)

        cat_key = pattern.category.value if hasattr(pattern.category, 'value') else str(pattern.category)
        categories[cat_key] = categories.get(cat_key, 0) + 1

        risk_key = pattern.risk_level.value if hasattr(pattern.risk_level, 'value') else str(pattern.risk_level)
        risk_levels[risk_key] = risk_levels.get(risk_key, 0) + 1

    # Check for additional pattern files
    if patterns_dir.exists():
        for pattern_file in patterns_dir.glob("*.json"):
            if pattern_file.name != "default_patterns.json":
                try:
                    additional = lib.load_from_json(pattern_file)
                    for pattern in additional:
                        pattern_dict = {
                            "id": pattern.pattern_id,
                            "category": pattern.category.value if hasattr(pattern.category, 'value') else str(pattern.category),
                            "name": pattern.name,
                            "description": pattern.description,
                            "risk_level": pattern.risk_level.value if hasattr(pattern.risk_level, 'value') else str(pattern.risk_level),
                            "payload_template": pattern.payload_template[:100] + "..." if len(pattern.payload_template) > 100 else pattern.payload_template,
                        }
                        if pattern_dict not in all_patterns:
                            all_patterns.append(pattern_dict)
                except Exception:
                    pass  # Skip files that can't be parsed

    return {
        "patterns": all_patterns,
        "total": len(all_patterns),
        "by_category": categories,
        "by_risk_level": risk_levels,
        "metadata": lib.metadata,
    }
