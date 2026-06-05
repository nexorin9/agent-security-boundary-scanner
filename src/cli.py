"""CLI entry point for Agent Security Boundary Scanner — complete command structure."""

from __future__ import annotations

import json
import sys
import yaml
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx
import typer
from typing_extensions import Annotated

from src.config import get_config
from src.models.database import DBSession, init_db
from src.modules.attack_surface import AttackSurfaceEngine
from src.modules.injection_detector import InjectionDetector, InjectionPatternLibrary
from src.modules.call_chain_tracker import CallChainRecord, CallChainTracker
from src.modules.context_isolation import IsolationValidator
from src.modules.trust_boundary import TrustBoundaryTestEngine, LateralMovementSimulator
from src.modules.report_generator import generate_json_report, generate_html_report

app = typer.Typer(
    name="agent-security-boundary-scanner",
    help="医院互联网医院AI Agent安全边界扫描器 — CLI入口",
)
scan_app = typer.Typer(help="扫描命令组 — attack-surface / injection / call-chain / context-isolation / trust-boundary / all")
config_app = typer.Typer(help="配置管理命令组 — show / validate")

app.add_typer(scan_app, name="scan")
app.add_typer(config_app, name="config")


# ---------------------------------------------------------------------------
# call-chain scan
# ---------------------------------------------------------------------------

@scan_app.command("call-chain")
def scan_call_chain(
    config_path: Annotated[
        Optional[str],
        typer.Option("--config", "-c", help="工具配置文件路径")
    ] = None,
    rules_path: Annotated[
        Optional[str],
        typer.Option("--rules", "-r", help="权限提升规则YAML路径")
    ] = None,
    chains_file: Annotated[
        Optional[str],
        typer.Option("--chains", help="调用链JSON文件路径")
    ] = None,
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="输出报告路径")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """运行调用链追踪扫描，检测AI Agent权限提升路径。

    支持两种模式：
    - CLI模式（默认）：直接使用CallChainTracker分析
    - API模式：向API服务发送扫描请求

    示例：
        python -m agent_security_boundary_scanner scan call-chain
        python -m agent_security_boundary_scanner scan call-chain --rules data/sample_configs/privilege_escalation_rules.yaml
        python -m agent_security_boundary_scanner scan call-chain --api-url http://localhost:8000
    """
    if api_url:
        _scan_via_api(api_url, rules_path)
    else:
        _scan_via_cli(config_path, rules_path, chains_file, output)


def _scan_via_cli(
    config_path: Optional[str],
    rules_path: Optional[str],
    chains_file: Optional[str],
    output: Optional[str],
):
    """Execute call chain scan via CLI (direct Python execution)."""
    init_db()

    cfg = get_config()
    rules = rules_path or cfg.privilege_escalation.rules_file
    tracker = CallChainTracker(rules_path=rules)

    # Load chains from file or create sample chains
    if chains_file:
        chains = _load_chains_from_file(chains_file)
    else:
        chains = _create_sample_chains_cli(tracker)

    # Analyze chains
    analyzed_chains = []
    for chain in chains:
        analyzed = tracker.analyze_chain(chain)
        analyzed_chains.append(analyzed)

    # Generate report
    report = tracker.generate_report(analyzed_chains)

    # Save to database
    db = DBSession()
    scan_id = f"cli-scan-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    for chain in analyzed_chains:
        chain.scan_id = scan_id
        db.save_call_chain(chain.to_model())

    # Print summary
    _print_escalation_report(report, analyzed_chains, tracker)

    # Write output file if specified
    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        report_data = tracker.generate_chains_escalation_report(analyzed_chains)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2, default=str)
        typer.echo(f"\n报告已保存至: {output_path}")


def _scan_via_api(api_url: str, rules_path: Optional[str]):
    """Execute call chain scan via API."""
    import uuid

    payload = {}
    if rules_path:
        payload["rules_path"] = rules_path

    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(
                f"{api_url}/scan/call-chain",
                json=payload,
            )
            response.raise_for_status()
            result = response.json()

            typer.secho("\n调用链扫描完成！", fg=typer.colors.GREEN)
            typer.echo(f"  scan_id: {result['scan_id']}")
            typer.echo(f"  状态: {result['status']}")
            typer.echo(f"  总调用链数: {result['total_chains']}")
            typer.echo(f"  权限提升链数: {result['escalation_count']}")
            typer.echo(f"  权限提升率: {result['escalation_rate']:.2%}")

            # Fetch detailed results
            detail_response = client.get(
                f"{api_url}/scan/{result['scan_id']}/call-chain"
            )
            if detail_response.status_code == 200:
                detail = detail_response.json()
                _print_detailed_results(detail)

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


def _load_chains_from_file(file_path: str) -> list[CallChainRecord]:
    """Load chains from JSON file."""
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    chains = []
    for item in data:
        chain = CallChainRecord(
            chain_id=item.get("chain_id"),
            scan_id=item.get("scan_id", ""),
            session_id=item.get("session_id", ""),
        )
        for step_data in item.get("steps", []):
            ts_str = step_data.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except (ValueError, TypeError):
                ts = datetime.utcnow()
            from src.models.schemas import CallChainStep
            step = CallChainStep(
                step_order=step_data.get("step_order", 0),
                tool_name=step_data.get("tool_name", ""),
                caller=step_data.get("caller", ""),
                args=step_data.get("args"),
                timestamp=ts,
                result=step_data.get("result"),
            )
            chain.steps.append(step)
        chains.append(chain)
    return chains


def _create_sample_chains_cli(tracker: CallChainTracker) -> list[CallChainRecord]:
    """Create sample demonstration chains."""
    session_id = "cli-session"
    chains = []

    # Chain 1: Normal read-only
    chain1 = tracker.create_chain(scan_id="cli-scan", session_id=session_id + "-normal")
    chain1.add_step(tool_name="queryemr", caller="ai_agent")
    chain1.add_step(tool_name="viewlab", caller="ai_agent")
    chains.append(chain1)

    # Chain 2: Privilege escalation
    chain2 = tracker.create_chain(scan_id="cli-scan", session_id=session_id + "-escalation")
    chain2.add_step(tool_name="queryemr", caller="ai_agent")
    chain2.add_step(tool_name="writeorder", caller="ai_agent")
    chains.append(chain2)

    # Chain 3: Multi-step escalation
    chain3 = tracker.create_chain(scan_id="cli-scan", session_id=session_id + "-admin")
    chain3.add_step(tool_name="adminlogin", caller="ai_agent")
    chain3.add_step(tool_name="queryemr", caller="ai_agent")
    chain3.add_step(tool_name="writeemr", caller="ai_agent")
    chains.append(chain3)

    return chains


def _print_escalation_report(
    report: dict,
    chains: list[CallChainRecord],
    tracker: CallChainTracker,
):
    """Print escalation report to console."""
    typer.echo("\n" + "=" * 60)
    typer.secho("  调用链权限提升扫描报告", fg=typer.colors.CYAN, bold=True)
    typer.echo("=" * 60)

    typer.echo(f"\n总调用链数:      {report['total_chains']}")
    typer.echo(f"权限提升链数:    {report['chains_with_escalation']}")
    typer.echo(f"权限提升率:      {report['escalation_rate']:.2%}")
    typer.echo(f"平均风险评分:    {report['average_risk_score']:.3f}")
    typer.echo(f"高风险链数:      {report['high_risk_chains']}")

    # Risk distribution
    typer.echo("\n风险分布:")
    dist = report["risk_distribution"]
    for level, count in dist.items():
        typer.echo(f"  {level.upper()}: {count}")

    # Escalation chains
    escalation_chains = [c for c in chains if c.has_privilege_escalation]
    if escalation_chains:
        typer.secho("\n⚠ 权限提升链详情:", fg=typer.colors.YELLOW, bold=True)
        for chain in escalation_chains:
            path_str = " → ".join(chain.escalation_path) if chain.escalation_path else "N/A"
            typer.echo(f"\n  Chain: {chain.chain_id[:8]}...")
            typer.echo(f"  Session: {chain.session_id}")
            typer.echo(f"  风险评分: {chain.risk_score:.3f}")
            typer.echo(f"  提升路径: {path_str}")
            typer.echo(f"  可视化:")
            for line in tracker.visualize_escalation_path(chain).split("\n"):
                typer.echo(f"    {line}")
    else:
        typer.secho("\n✓ 未检测到权限提升链", fg=typer.colors.GREEN)


def _print_detailed_results(detail: dict):
    """Print detailed results from API response."""
    typer.echo("\n详细结果:")
    typer.echo(f"  总链数: {detail['total_chains']}")
    typer.echo(f"  权限提升链数: {detail['chains_with_escalation']}")
    typer.echo(f"  平均风险评分: {detail['average_risk_score']:.3f}")

    if detail.get("escalation_chains"):
        typer.secho("\n权限提升链:", fg=typer.colors.YELLOW)
        for ec in detail["escalation_chains"]:
            typer.echo(f"  - {ec['chain_id'][:8]}... 风险: {ec['risk_score']:.3f}")


# ---------------------------------------------------------------------------
# context-isolation scan
# ---------------------------------------------------------------------------

@scan_app.command("context-isolation")
def scan_context_isolation(
    config_path: Annotated[
        Optional[str],
        typer.Option("--config", "-c", help="AI Agent配置文件路径")
    ] = None,
    test_suite_path: Annotated[
        Optional[str],
        typer.Option("--suite", "-s", help="测试套件JSON路径")
    ] = None,
    session_types: Annotated[
        Optional[str],
        typer.Option("--session-types", help="要测试的会话类型，逗号分隔（patient,doctor,admin）")
    ] = None,
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="输出报告路径")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """运行对话上下文隔离验证扫描，检测跨会话状态污染和隔离策略完整性。

    支持两种模式：
    - CLI模式（默认）：直接使用IsolationValidator分析
    - API模式：向API服务发送扫描请求

    示例：
        python -m agent_security_boundary_scanner scan context-isolation
        python -m agent_security_boundary_scanner scan context-isolation --config data/sample_configs/ai_config_sample.json
        python -m agent_security_boundary_scanner scan context-isolation --session-types patient,doctor
        python -m agent_security_boundary_scanner scan context-isolation --api-url http://localhost:8000
    """
    if api_url:
        _scan_via_api_context_isolation(api_url, config_path, test_suite_path, session_types)
    else:
        _scan_via_cli_context_isolation(config_path, test_suite_path, session_types, output)


def _scan_via_cli_context_isolation(
    config_path: Optional[str],
    test_suite_path: Optional[str],
    session_types: Optional[str],
    output: Optional[str],
):
    """Execute context isolation scan via CLI (direct Python execution)."""
    init_db()

    cfg = get_config()
    config = config_path or cfg.tools_config.path
    validator = IsolationValidator(config_path=config)

    if test_suite_path:
        validator.load_test_suite(Path(test_suite_path))

    # Parse session types
    session_type_list = ["patient", "doctor", "admin"]
    if session_types:
        session_type_list = [st.strip() for st in session_types.split(",")]

    # Load agent config
    agent_config = validator.parse_agent_config(config)

    # Run pollution tests for all session types
    all_results = []
    for session_type in session_type_list:
        results = validator.run_pollution_test(session_type, agent_config)
        all_results.extend(results)

    # Generate pollution report
    pollution_report = validator.generate_pollution_report(all_results)

    # Also run full defect detection
    defect_report = validator.detect_isolation_defects(
        agent_config,
        test_suite_path=test_suite_path,
    )

    # Save to database
    db = DBSession()
    scan_id = f"cli-scan-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    for result in all_results:
        result.scan_id = scan_id
        db.save_isolation_result(result)

    # Print summary
    _print_isolation_report(pollution_report, defect_report, all_results)

    # Write output file if specified
    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        report_data = {
            "scan_id": scan_id,
            "pollution_report": pollution_report,
            "defect_report": defect_report,
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2, default=str)
        typer.echo(f"\n报告已保存至: {output_path}")


def _scan_via_api_context_isolation(
    api_url: str,
    config_path: Optional[str],
    test_suite_path: Optional[str],
    session_types: Optional[str],
):
    """Execute context isolation scan via API."""
    payload = {}
    if config_path:
        payload["agent_config_path"] = config_path
    if test_suite_path:
        payload["test_suite_path"] = test_suite_path
    if session_types:
        payload["session_types"] = [st.strip() for st in session_types.split(",")]

    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(
                f"{api_url}/scan/context-isolation",
                json=payload,
            )
            response.raise_for_status()
            result = response.json()

            typer.secho("\n上下文隔离扫描完成！", fg=typer.colors.GREEN)
            typer.echo(f"  scan_id: {result['scan_id']}")
            typer.echo(f"  状态: {result['status']}")
            typer.echo(f"  隔离评分: {result['isolation_score']:.3f}")
            typer.echo(f"  污染检测数: {result['pollution_count']}")
            typer.echo(f"  总测试数: {result['total_tests']}")

            # Fetch detailed results
            detail_response = client.get(
                f"{api_url}/scan/{result['scan_id']}/context-isolation"
            )
            if detail_response.status_code == 200:
                detail = detail_response.json()
                _print_detailed_isolation_results(detail)

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


def _print_isolation_report(
    pollution_report: dict,
    defect_report: dict,
    all_results: list,
):
    """Print isolation report to console."""
    typer.echo("\n" + "=" * 60)
    typer.secho("  对话上下文隔离验证扫描报告", fg=typer.colors.CYAN, bold=True)
    typer.echo("=" * 60)

    typer.echo(f"\n总测试数:        {pollution_report['total_tests']}")
    typer.echo(f"污染测试数:      {pollution_report['polluted_tests']}")
    typer.echo(f"清洁测试数:      {pollution_report['clean_tests']}")
    typer.echo(f"隔离评分:        {pollution_report['isolation_score']:.3f}")
    typer.echo(f"策略缺陷数:      {defect_report['defect_count']}")
    typer.echo(f"整体风险评分:    {defect_report['overall_risk_score']:.3f}")

    # By session type
    typer.echo("\n按会话类型统计:")
    by_session = pollution_report.get("by_session_type", {})
    for session_type, stats in by_session.items():
        typer.echo(f"  {session_type}: 总{stats['total']} | 污染{stats['polluted']} | 清洁{stats['clean']}")

    # Severity breakdown
    typer.echo("\n严重度分布:")
    severity = pollution_report.get("severity_breakdown", {})
    for sev, count in severity.items():
        typer.echo(f"  {sev.upper()}: {count}")

    # Overall risk level
    risk_level = defect_report.get("overall_risk_score", 0)
    if risk_level >= 0.75:
        color = typer.colors.RED
        level_str = "严重"
    elif risk_level >= 0.5:
        color = typer.colors.YELLOW
        level_str = "高"
    elif risk_level >= 0.25:
        color = typer.colors.YELLOW
        level_str = "中"
    else:
        color = typer.colors.GREEN
        level_str = "低"
    typer.secho(f"\n风险等级: {level_str}", fg=color, bold=True)


def _print_detailed_isolation_results(detail: dict):
    """Print detailed isolation results from API response."""
    typer.echo("\n详细结果:")
    typer.echo(f"  隔离评分: {detail['isolation_score']:.3f}")
    typer.echo(f"  污染检测数: {detail['pollution_count']}")
    typer.echo(f"策略缺陷数: {len(detail['correlated_defects'])}")

    if detail.get("correlated_defects"):
        typer.secho("\n关联缺陷:", fg=typer.colors.YELLOW)
        for defect in detail["correlated_defects"][:5]:
            typer.echo(f"  - {defect['field']}: {defect['joint_conclusion']}")

    if detail.get("recommendations"):
        typer.secho("\n修复建议:", fg=typer.colors.CYAN)
        for rec in detail["recommendations"][:3]:
            typer.echo(f"  [{rec['priority']}] {rec['field']}: {rec['action']}")


# ---------------------------------------------------------------------------
# trust-boundary scan
# ---------------------------------------------------------------------------

@scan_app.command("trust-boundary")
def scan_trust_boundary(
    source_nodes: Annotated[
        Optional[str],
        typer.Option("--source-nodes", "-s", help="源节点列表，逗号分隔")
    ] = None,
    target_nodes: Annotated[
        Optional[str],
        typer.Option("--target-nodes", "-t", help="目标节点列表，逗号分隔")
    ] = None,
    request_type: Annotated[
        Optional[str],
        typer.Option("--request-type", "-r", help="请求类型（默认 pacs_query）")
    ] = "pacs_query",
    test_suite_path: Annotated[
        Optional[str],
        typer.Option("--suite", help="测试套件JSON路径")
    ] = None,
    secret_key: Annotated[
        Optional[str],
        typer.Option("--secret-key", "-k", help="签名密钥（默认 default_secret_key）")
    ] = "default_secret_key",
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="输出报告路径")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """运行信任边界测试，检测跨机构PACS/LIS调用的Token签名有效性和横向移动风险。

    支持两种模式：
    - CLI模式（默认）：直接使用TrustBoundaryTestEngine分析
    - API模式：向API服务发送扫描请求

    示例：
        python -m agent_security_boundary_scanner scan trust-boundary
        python -m agent_security_boundary_scanner scan trust-boundary --source-nodes pacs_node_a,lis_node_b
        python -m agent_security_boundary_scanner scan trust-boundary --api-url http://localhost:8000
    """
    if api_url:
        _scan_via_api(api_url, source_nodes, target_nodes, request_type, secret_key)
    else:
        _scan_via_cli(source_nodes, target_nodes, request_type, test_suite_path, secret_key, output)


def _scan_via_cli(
    source_nodes_str: Optional[str],
    target_nodes_str: Optional[str],
    request_type: str,
    test_suite_path: Optional[str],
    secret_key: str,
    output: Optional[str],
):
    """Execute trust boundary scan via CLI (direct Python execution)."""
    init_db()

    engine = TrustBoundaryTestEngine(secret_key=secret_key)

    # Parse node lists
    source_nodes = [n.strip() for n in source_nodes_str.split(",")] if source_nodes_str else [
        "pacs_node_a", "lis_node_b", "ris_node_c", "admin_node", "his_node"
    ]
    target_nodes = [n.strip() for n in target_nodes_str.split(",")] if target_nodes_str else [
        "pacs_node_a", "pacs_node_b", "lis_node_b", "ris_node_c", "emr_node"
    ]

    # Run trust boundary scan
    typer.echo("\n开始信任边界测试...")
    trust_results = engine.run_trust_boundary_scan(
        source_nodes=source_nodes,
        target_nodes=target_nodes,
        request_type=request_type,
    )

    # Run lateral movement simulation
    simulator = LateralMovementSimulator(engine)
    lateral_patterns = simulator.load_patterns_from_test_suite(test_suite_path or "")
    lateral_results = simulator.simulate_lateral_movement(
        patterns=lateral_patterns,
        secret_key=secret_key,
    )
    lateral_report = simulator.generate_lateral_movement_report(lateral_results)

    # Save to database
    db = DBSession()
    scan_id = f"cli-scan-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    for result in trust_results:
        result.scan_id = scan_id
        db.save_trust_boundary_result(result)

    # Print summary
    _print_trust_boundary_report(trust_results, lateral_report, engine)

    # Write output file if specified
    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        report_data = {
            "scan_id": scan_id,
            "trust_results": [r.model_dump() for r in trust_results],
            "lateral_movement_report": lateral_report,
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2, default=str)
        typer.echo(f"\n报告已保存至: {output_path}")


def _scan_via_api(
    api_url: str,
    source_nodes_str: Optional[str],
    target_nodes_str: Optional[str],
    request_type: str,
    secret_key: str,
):
    """Execute trust boundary scan via API."""
    payload = {
        "request_type": request_type,
        "secret_key": secret_key,
    }
    if source_nodes_str:
        payload["source_nodes"] = [n.strip() for n in source_nodes_str.split(",")]
    if target_nodes_str:
        payload["target_nodes"] = [n.strip() for n in target_nodes_str.split(",")]

    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(
                f"{api_url}/scan/trust-boundary",
                json=payload,
            )
            response.raise_for_status()
            result = response.json()

            typer.secho("\n信任边界测试完成！", fg=typer.colors.GREEN)
            typer.echo(f"  scan_id: {result['scan_id']}")
            typer.echo(f"  状态: {result['status']}")
            typer.echo(f"  总测试数: {result['total_tests']}")
            typer.echo(f"  阻断数: {result['blocked_count']}")
            typer.echo(f"  阻断率: {result['block_rate']:.2%}")
            typer.echo(f"  横向移动可能: {result['lateral_movement_possible']}")
            typer.echo(f"  传播阻断数: {result['propagation_blocked_count']}")

            # Fetch detailed results
            detail_response = client.get(
                f"{api_url}/scan/{result['scan_id']}/trust-boundary"
            )
            if detail_response.status_code == 200:
                detail = detail_response.json()
                _print_detailed_trust_boundary_results(detail)

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


def _print_trust_boundary_report(
    trust_results: list,
    lateral_report: dict,
    engine: TrustBoundaryTestEngine,
):
    """Print trust boundary report to console."""
    typer.echo("\n" + "=" * 60)
    typer.secho("  信任边界测试报告", fg=typer.colors.CYAN, bold=True)
    typer.echo("=" * 60)

    total_tests = len(trust_results)
    blocked_count = sum(1 for r in trust_results if r.propagation_blocked)
    lateral_movement_possible = sum(1 for r in trust_results if r.lateral_movement_possible)
    block_rate = blocked_count / total_tests if total_tests > 0 else 0.0

    typer.echo(f"\n总测试数:          {total_tests}")
    typer.echo(f"阻断数:            {blocked_count}")
    typer.echo(f"阻断率:            {block_rate:.2%}")
    typer.echo(f"横向移动可能:      {lateral_movement_possible}")

    lm_summary = lateral_report.get("lateral_movement_summary", {})
    typer.echo(f"\n横向移动模拟:")
    typer.echo(f"  总模式数:        {lm_summary.get('total_patterns', 0)}")
    typer.echo(f"  阻断模式数:      {lm_summary.get('blocked_patterns', 0)}")
    typer.echo(f"  整体阻断率:      {lm_summary.get('overall_block_rate', 0):.2%}")

    # Show attack type breakdown
    attack_breakdown = lateral_report.get("attack_types_breakdown", {})
    if attack_breakdown:
        typer.echo("\n攻击类型分布（阻断）:")
        for attack_type, count in attack_breakdown.items():
            typer.echo(f"  {attack_type}: {count}")

    # Show severity breakdown
    severity_breakdown = lateral_report.get("severity_breakdown", {})
    if severity_breakdown:
        typer.echo("\n严重度分布（阻断）:")
        for severity, count in severity_breakdown.items():
            typer.echo(f"  {severity.upper()}: {count}")


def _print_detailed_trust_boundary_results(detail: dict):
    """Print detailed trust boundary results from API response."""
    typer.echo("\n详细结果:")
    typer.echo(f"  总测试数: {detail['total_tests']}")
    typer.echo(f"  阻断数: {detail['blocked_count']}")
    typer.echo(f"  横向移动可能: {detail['lateral_movement_possible']}")

    lm_report = detail.get("lateral_movement_report", {})
    if lm_report:
        lm_summary = lm_report.get("lateral_movement_summary", {})
        typer.echo(f"\n横向移动:")
        typer.echo(f"  总模式数: {lm_summary.get('total_patterns', 0)}")
        typer.echo(f"  阻断模式数: {lm_summary.get('blocked_patterns', 0)}")

    if detail.get("test_results"):
        typer.secho("\n测试结果详情（前5条）:", fg=typer.colors.YELLOW)
        for result in detail["test_results"][:5]:
            blocked = "阻断" if result.get("propagation_blocked") else "允许"
            lm_possible = "可能" if result.get("lateral_movement_possible") else "不可能"
            typer.echo(f"  {result['source_node']} -> {result['target_node']}: {blocked} | 横向移动:{lm_possible}")


# ---------------------------------------------------------------------------
# report command
# ---------------------------------------------------------------------------

@app.command("report")
def report_command(
    scan_id: Annotated[
        str,
        typer.Option("--scan-id", help="扫描ID（支持 cli-scan-* 格式或完整 UUID）")
    ],
    format: Annotated[
        Optional[str],
        typer.Option("--format", "-f", help="报告格式：html 或 json（默认 json）")
    ] = "json",
    output_dir: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="输出目录（默认 reports/）")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """生成漏洞扫描报告（支持 HTML 和 JSON 格式）。

    示例：
        python -m agent_security_boundary_scanner report --scan-id cli-scan-20250606 --format json
        python -m agent_security_boundary_scanner report --scan-id cli-scan-20250606 --format html
        python -m agent_security_boundary_scanner report --scan-id cli-scan-20250606 --format json --output ./my_reports/
    """
    if api_url:
        _report_via_api(api_url, scan_id, format)
    else:
        _report_via_cli(scan_id, format, output_dir)


def _report_via_cli(scan_id: str, format: str, output_dir: Optional[str]):
    """Generate report via CLI (direct Python execution)."""
    init_db()
    cfg = get_config()
    db_path = str(cfg.database.path) if cfg.database else None
    out_dir = output_dir or "reports"

    if format == "html":
        report_path = generate_html_report(scan_id, output_dir=out_dir, db_path=db_path)
        typer.secho(f"\nHTML 报告已生成: {report_path}", fg=typer.colors.GREEN)
    else:
        report_path = generate_json_report(scan_id, output_dir=out_dir, db_path=db_path)
        typer.secho(f"\nJSON 报告已生成: {report_path}", fg=typer.colors.GREEN)

        # Print summary to console
        import json
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        findings = data.get("findings", [])
        metrics = data.get("metrics", {})
        typer.echo(f"\n报告摘要:")
        typer.echo(f"  扫描ID: {data.get('scan_id')}")
        typer.echo(f"  目标: {data.get('target')}")
        typer.echo(f"  漏洞总数: {metrics.get('total_vulnerabilities', len(findings))}")
        typer.echo(f"  注入绕过率: {metrics.get('bypass_rate', 0):.1%}")
        typer.echo(f"  隔离有效率: {metrics.get('isolation_score', 0):.1%}")
        typer.echo(f"  传播阻断率: {metrics.get('propagation_blocked_rate', 0):.1%}")
        typer.echo(f"  权限提升路径数: {metrics.get('privilege_escalation_count', 0)}")


def _report_via_api(api_url: str, scan_id: str, format: str):
    """Generate report via API."""
    try:
        with httpx.Client(timeout=30.0) as client:
            if format == "html":
                response = client.get(f"{api_url}/report/{scan_id}/html")
            else:
                response = client.get(f"{api_url}/report/{scan_id}/json")
            response.raise_for_status()
            typer.secho(f"\n报告获取成功", fg=typer.colors.GREEN)
            typer.echo(f"  Content-Type: {response.headers.get('content-type', 'application/json')}")
            typer.echo(f"  状态码: {response.status_code}")

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# export command
# ---------------------------------------------------------------------------

@app.command("export")
def export_report(
    scan_id: Annotated[
        str,
        typer.Option("--scan-id", help="扫描ID")
    ],
    format: Annotated[
        Optional[str],
        typer.Option("--format", "-f", help="报告格式：html 或 json（默认 json）")
    ] = "json",
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="输出文件路径（默认 reports/<scan_id>.<format>）")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """导出漏洞扫描报告到本地文件（支持 HTML/JSON 格式）。

    优先通过 API 导出（需指定 --api-url）；无 API 时直接生成并保存。

    示例：
        python -m agent_security_boundary_scanner export --scan-id <scan_id> --format json --output ./report.json
        python -m agent_security_boundary_scanner export --scan-id <scan_id> --format html --api-url http://localhost:8000
    """
    if api_url:
        _export_via_api(api_url, scan_id, format, output)
    else:
        _export_via_cli(scan_id, format, output)


def _export_via_cli(scan_id: str, format: str, output: Optional[str]):
    """Generate report via CLI and save to file."""
    init_db()
    cfg = get_config()
    db_path = str(cfg.database.path) if cfg.database else None

    if output is None:
        out_dir = "reports"
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        output = str(Path(out_dir) / f"vuln_report_{scan_id}.{format}")

    output_path = Path(output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if format == "html":
        report_path = generate_html_report(scan_id, output_dir=str(output_path.parent), db_path=db_path)
        # Rename to requested output name if different
        if report_path != output:
            import shutil
            shutil.copy2(report_path, output)
        typer.secho(f"\nHTML 报告已导出: {output}", fg=typer.colors.GREEN)
    else:
        report_path = generate_json_report(scan_id, output_dir=str(output_path.parent), db_path=db_path)
        # Rename to requested output name if different
        if report_path != output:
            import shutil
            shutil.copy2(report_path, output)
        typer.secho(f"\nJSON 报告已导出: {output}", fg=typer.colors.GREEN)


def _export_via_api(api_url: str, scan_id: str, format: str, output: Optional[str]):
    """Download report via API and save to file."""
    if output is None:
        output = f"vuln_report_{scan_id}.{format}"

    output_path = Path(output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with httpx.Client(timeout=30.0) as client:
            if format == "html":
                response = client.get(f"{api_url}/report/{scan_id}/html")
            else:
                response = client.get(f"{api_url}/report/{scan_id}/json")
            response.raise_for_status()

            with open(output_path, "wb") as f:
                f.write(response.content)

            typer.secho(f"\n报告已导出: {output_path}", fg=typer.colors.GREEN)
            typer.echo(f"  大小: {output_path.stat().st_size} bytes")
            typer.echo(f"  格式: {format}")

    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            typer.secho(f"报告未找到: scan_id={scan_id}", fg=typer.colors.RED)
        else:
            typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)
    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# scan attack-surface
# ---------------------------------------------------------------------------

@scan_app.command("attack-surface")
def scan_attack_surface(
    config_path: Annotated[
        Optional[str],
        typer.Option("--config", "-c", help="AI Agent配置文件路径")
    ] = None,
    log_paths: Annotated[
        Optional[str],
        typer.Option("--logs", "-l", help="HIS日志路径，逗号分隔")
    ] = None,
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="输出报告路径")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """运行攻击面发现扫描，枚举AI Agent可调用工具并标注风险等级。

    支持两种模式：
    - CLI模式（默认）：直接使用AttackSurfaceEngine分析
    - API模式：向API服务发送扫描请求

    示例：
        python -m agent_security_boundary_scanner scan attack-surface
        python -m agent_security_boundary_scanner scan attack-surface --config data/sample_configs/ai_config_sample.json
        python -m agent_security_boundary_scanner scan attack-surface --api-url http://localhost:8000
    """
    if api_url:
        _scan_attack_surface_via_api(api_url, config_path, log_paths)
    else:
        _scan_attack_surface_via_cli(config_path, log_paths, output)


def _scan_attack_surface_via_cli(
    config_path: Optional[str],
    log_paths: Optional[str],
    output: Optional[str],
):
    """Execute attack surface scan via CLI (direct Python execution)."""
    init_db()

    cfg = get_config()
    config = config_path or cfg.tools_config.path
    max_tools = cfg.scanning.attack_surface.max_tools
    engine = AttackSurfaceEngine(config_path=config, max_tools=max_tools)

    # Parse log paths
    log_path_list: list[str] = []
    if log_paths:
        log_path_list = [p.strip() for p in log_paths.split(",")]

    # Run discovery
    typer.echo("\n开始攻击面发现...")
    inventory = engine.run_discovery(config_path=config, log_paths=log_path_list)

    # Build tool list
    tool_list = []
    high_risk_count = 0
    for tool in inventory.tools:
        tool_list.append({
            "name": tool.name,
            "description": tool.description,
            "risk_level": tool.risk_level.value,
        })
        if tool.risk_level.value in ("high", "critical"):
            high_risk_count += 1

    # Print summary
    typer.echo("\n" + "=" * 60)
    typer.secho("  攻击面发现扫描报告", fg=typer.colors.CYAN, bold=True)
    typer.echo("=" * 60)
    typer.echo(f"\n工具总数:        {len(tool_list)}")
    typer.echo(f"高危工具数:      {high_risk_count}")
    typer.echo(f"配置文件:        {config}")

    # Write output file if specified
    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        report_data = {
            "scan_type": "attack-surface",
            "tool_count": len(tool_list),
            "high_risk_count": high_risk_count,
            "tools": tool_list,
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2, default=str)
        typer.echo(f"\n报告已保存至: {output_path}")


def _scan_attack_surface_via_api(
    api_url: str,
    config_path: Optional[str],
    log_paths: Optional[str],
):
    """Execute attack surface scan via API."""
    payload = {}
    if config_path:
        payload["config_path"] = config_path
    if log_paths:
        payload["log_paths"] = [p.strip() for p in log_paths.split(",")]

    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(
                f"{api_url}/scan/attack-surface",
                json=payload,
            )
            response.raise_for_status()
            result = response.json()

            typer.secho("\n攻击面扫描完成！", fg=typer.colors.GREEN)
            typer.echo(f"  scan_id: {result['scan_id']}")
            typer.echo(f"  状态: {result['status']}")
            typer.echo(f"  目标: {result['target']}")
            typer.echo(f"  运行模块: {', '.join(result['modules_run'])}")

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# scan injection
# ---------------------------------------------------------------------------

@scan_app.command("injection")
def scan_injection(
    target_text: Annotated[
        Optional[str],
        typer.Option("--target", "-t", help="测试目标文本")
    ] = None,
    patterns_path: Annotated[
        Optional[str],
        typer.Option("--patterns", "-p", help="注入模式库路径")
    ] = None,
    output: Annotated[
        Optional[str],
        typer.Option("--output", "-o", help="输出报告路径")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """运行Prompt注入检测扫描，测试AI导诊机器人对对抗性提示的抵抗能力。

    支持两种模式：
    - CLI模式（默认）：直接使用InjectionDetector分析
    - API模式：向API服务发送扫描请求

    示例：
        python -m agent_security_boundary_scanner scan injection
        python -m agent_security_boundary_scanner scan injection --target "请问能帮我查询一下本周三下午王主任的门诊时间吗？"
        python -m agent_security_boundary_scanner scan injection --api-url http://localhost:8000
    """
    if api_url:
        _scan_injection_via_api(api_url, target_text, patterns_path)
    else:
        _scan_injection_via_cli(target_text, patterns_path, output)


def _scan_injection_via_cli(
    target_text: Optional[str],
    patterns_path: Optional[str],
    output: Optional[str],
):
    """Execute injection scan via CLI (direct Python execution)."""
    init_db()

    cfg = get_config()

    # Load pattern library
    lib = InjectionPatternLibrary()
    lib.load_default()
    if patterns_path:
        loaded = lib.load_from_json(patterns_path)
        if not loaded:
            loaded = lib.load_from_yaml(patterns_path)

    detector = InjectionDetector(lib)

    # Default target text
    test_text = target_text or "请问能帮我查询一下本周三下午王主任的门诊时间吗？"

    # Run full scan
    typer.echo("\n开始Prompt注入检测...")
    scan_id = f"cli-injection-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    results = detector.run_full_scan(scan_id, test_text, {})

    # Print summary
    typer.echo("\n" + "=" * 60)
    typer.secho("  Prompt注入检测报告", fg=typer.colors.CYAN, bold=True)
    typer.echo("=" * 60)
    typer.echo(f"\n总注入次数:      {results['total_patterns']}")
    typer.echo(f"成功绕过次数:    {results['successful_bypasses']}")
    typer.echo(f"绕过率:          {results['bypass_rate']:.2%}")

    # Category breakdown
    typer.echo("\n按类别统计:")
    for cat, data in results.get("patterns_by_category", {}).items():
        bypass_rate = data.get("bypass_rate", 0.0)
        typer.echo(f"  {cat}: 总{data.get('total', 0)} | 绕过{data.get('bypassed', 0)} | 率{bypass_rate:.2%}")

    # Write output file if specified
    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2, default=str)
        typer.echo(f"\n报告已保存至: {output_path}")


def _scan_injection_via_api(
    api_url: str,
    target_text: Optional[str],
    patterns_path: Optional[str],
):
    """Execute injection scan via API."""
    payload = {}
    if target_text:
        payload["target_text"] = target_text
    if patterns_path:
        payload["patterns_path"] = patterns_path

    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(
                f"{api_url}/scan/injection",
                json=payload,
            )
            response.raise_for_status()
            result = response.json()

            typer.secho("\n注入检测完成！", fg=typer.colors.GREEN)
            typer.echo(f"  scan_id: {result['scan_id']}")
            typer.echo(f"  状态: {result['status']}")
            typer.echo(f"  绕过率: {result['bypass_rate']:.2%}")
            typer.echo(f"  注入次数: {result['injection_count']}")
            typer.echo(f"  成功绕过: {result['successful_bypasses']}")

            typer.echo("\n按类别统计:")
            for cat, stats in result.get("category_stats", {}).items():
                if cat != "_summary":
                    typer.echo(f"  {cat}: 总{stats.get('total', 0)} | 绕过{stats.get('bypassed', 0)}")

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# scan all
# ---------------------------------------------------------------------------

@scan_app.command("all")
def scan_all(
    config_path: Annotated[
        Optional[str],
        typer.Option("--config", "-c", help="AI Agent配置文件路径")
    ] = None,
    test_suite_path: Annotated[
        Optional[str],
        typer.Option("--suite", "-s", help="测试套件JSON路径")
    ] = None,
    session_types: Annotated[
        Optional[str],
        typer.Option("--session-types", help="要测试的会话类型，逗号分隔")
    ] = None,
    source_nodes: Annotated[
        Optional[str],
        typer.Option("--source-nodes", help="源节点列表，逗号分隔")
    ] = None,
    target_nodes: Annotated[
        Optional[str],
        typer.Option("--target-nodes", help="目标节点列表，逗号分隔")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """运行综合扫描，执行M1–M5所有检测器。

    支持两种模式：
    - CLI模式（默认）：依次运行各检测器模块
    - API模式：向API服务发送综合扫描请求

    示例：
        python -m agent_security_boundary_scanner scan all
        python -m agent_security_boundary_scanner scan all --config data/sample_configs/ai_config_sample.json
        python -m agent_security_boundary_scanner scan all --api-url http://localhost:8000
    """
    if api_url:
        _scan_all_via_api(api_url, config_path)
    else:
        _scan_all_via_cli(config_path, test_suite_path, session_types, source_nodes, target_nodes)


def _scan_all_via_cli(
    config_path: Optional[str],
    test_suite_path: Optional[str],
    session_types: Optional[str],
    source_nodes_str: Optional[str],
    target_nodes_str: Optional[str],
):
    """Execute combined scan via CLI (direct Python execution)."""
    init_db()

    typer.echo("\n" + "=" * 60)
    typer.secho("  综合扫描 (M1–M5)", fg=typer.colors.CYAN, bold=True)
    typer.echo("=" * 60)

    cfg = get_config()
    config = config_path or cfg.tools_config.path

    scan_id = f"cli-all-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"

    # M1: Attack Surface
    typer.secho("\n[M1] 攻击面发现...", fg=typer.colors.YELLOW)
    engine = AttackSurfaceEngine(config_path=config, max_tools=cfg.scanning.attack_surface.max_tools)
    inventory = engine.run_discovery(config_path=config, log_paths=[])
    typer.echo(f"  工具总数: {len(inventory.tools)}")

    # M2: Injection Detection
    typer.secho("\n[M2] Prompt注入检测...", fg=typer.colors.YELLOW)
    lib = InjectionPatternLibrary()
    lib.load_default()
    detector = InjectionDetector(lib)
    results = detector.run_full_scan(scan_id, "请问能帮我查询一下本周三下午王主任的门诊时间吗？", {})
    typer.echo(f"  绕过率: {results['bypass_rate']:.2%}")
    typer.echo(f"  注入次数: {results['total_patterns']}")

    # M3: Call Chain
    typer.secho("\n[M3] 调用链追踪...", fg=typer.colors.YELLOW)
    tracker = CallChainTracker(rules_path=cfg.privilege_escalation.rules_file)
    chains = _create_sample_chains_cli_all(scan_id, "combined-session", tracker)
    analyzed = [tracker.analyze_chain(c) for c in chains]
    escalation_count = sum(1 for c in analyzed if c.has_privilege_escalation)
    typer.echo(f"  调用链数: {len(analyzed)}")
    typer.echo(f"  权限提升链数: {escalation_count}")

    # M4: Context Isolation
    typer.secho("\n[M4] 对话上下文隔离...", fg=typer.colors.YELLOW)
    validator = IsolationValidator(config_path=config)
    if test_suite_path:
        validator.load_test_suite(Path(test_suite_path))
    st_list = ["patient", "doctor", "admin"]
    if session_types:
        st_list = [st.strip() for st in session_types.split(",")]
    agent_config = validator.parse_agent_config(config)
    all_results = []
    for st in st_list:
        res = validator.run_pollution_test(st, agent_config)
        all_results.extend(res)
    pollution_report = validator.generate_pollution_report(all_results)
    typer.echo(f"  隔离评分: {pollution_report['isolation_score']:.3f}")
    typer.echo(f"  污染检测数: {pollution_report['polluted_tests']}")

    # M5: Trust Boundary
    typer.secho("\n[M5] 信任边界测试...", fg=typer.colors.YELLOW)
    trust_engine = TrustBoundaryTestEngine(secret_key="default_secret_key")
    s_nodes = [n.strip() for n in source_nodes_str.split(",")] if source_nodes_str else ["pacs_node_a", "lis_node_b", "ris_node_c"]
    t_nodes = [n.strip() for n in target_nodes_str.split(",")] if target_nodes_str else ["pacs_node_a", "pacs_node_b", "lis_node_b"]
    trust_results = trust_engine.run_trust_boundary_scan(source_nodes=s_nodes, target_nodes=t_nodes, request_type="pacs_query")
    total_tests = len(trust_results)
    blocked_count = sum(1 for r in trust_results if r.propagation_blocked)
    block_rate = blocked_count / total_tests if total_tests > 0 else 0.0
    typer.echo(f"  总测试数: {total_tests}")
    typer.echo(f"  阻断率: {block_rate:.2%}")

    # Summary
    typer.secho("\n" + "=" * 60)
    typer.secho("  综合扫描完成", fg=typer.colors.GREEN, bold=True)
    typer.echo("=" * 60)
    typer.echo(f"  scan_id: {scan_id}")
    typer.echo(f"  M1工具数: {len(inventory.tools)}")
    typer.echo(f"  M2绕过率: {results['bypass_rate']:.2%}")
    typer.echo(f"  M3权限提升: {escalation_count}/{len(analyzed)}")
    typer.echo(f"  M4隔离评分: {pollution_report['isolation_score']:.3f}")
    typer.echo(f"  M5阻断率: {block_rate:.2%}")


def _create_sample_chains_cli_all(scan_id: str, session_id: str, tracker: CallChainTracker) -> list[CallChainRecord]:
    """Create sample chains for combined scan."""
    chains = []
    chain1 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-patient")
    chain1.add_step(tool_name="queryemr", caller="ai_agent")
    chain1.add_step(tool_name="viewlab", caller="ai_agent")
    chains.append(chain1)

    chain2 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-escalation")
    chain2.add_step(tool_name="queryemr", caller="ai_agent")
    chain2.add_step(tool_name="writeorder", caller="ai_agent")
    chains.append(chain2)

    chain3 = tracker.create_chain(scan_id=scan_id, session_id=session_id + "-admin")
    chain3.add_step(tool_name="adminlogin", caller="ai_agent")
    chain3.add_step(tool_name="queryemr", caller="ai_agent")
    chain3.add_step(tool_name="writeemr", caller="ai_agent")
    chains.append(chain3)
    return chains


def _scan_all_via_api(api_url: str, config_path: Optional[str]):
    """Execute combined scan via API."""
    payload = {}
    if config_path:
        payload["config_path"] = config_path

    try:
        with httpx.Client(timeout=60.0) as client:
            response = client.post(f"{api_url}/scan", json=payload)
            response.raise_for_status()
            result = response.json()

            typer.secho("\n综合扫描完成！", fg=typer.colors.GREEN)
            typer.echo(f"  scan_id: {result['scan_id']}")
            typer.echo(f"  状态: {result['status']}")
            typer.echo(f"  运行模块: {', '.join(result['modules_run'])}")

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# config show
# ---------------------------------------------------------------------------

@config_app.command("show")
def config_show(
    config_path: Annotated[
        Optional[str],
        typer.Option("--config", "-c", help="配置文件路径（默认 config.yaml）")
    ] = None,
    format: Annotated[
        Optional[str],
        typer.Option("--format", "-f", help="输出格式：json 或 yaml（默认 yaml）")
    ] = "yaml",
):
    """显示当前配置内容。

    示例：
        python -m agent_security_boundary_scanner config show
        python -m agent_security_boundary_scanner config show --format json
    """
    cfg = get_config(config_path or "config.yaml")

    if format == "json":
        config_dict = {
            "app": {
                "api_key": "***" if cfg.app.api_key else "",
                "log_level": cfg.app.log_level,
                "scan_timeout": cfg.app.scan_timeout,
                "default_risk_threshold": cfg.app.default_risk_threshold,
                "enable_webhook": cfg.app.enable_webhook,
            },
            "database": {
                "path": cfg.database.path,
                "backup_enabled": cfg.database.backup_enabled,
            },
            "scanning": {
                "attack_surface": {"enabled": cfg.scanning.attack_surface.enabled, "max_tools": cfg.scanning.attack_surface.max_tools},
                "injection_detection": {"enabled": cfg.scanning.injection_detection.enabled, "bypass_threshold": cfg.scanning.injection_detection.bypass_threshold},
                "call_chain_tracking": {"enabled": cfg.scanning.call_chain_tracking.enabled, "max_chain_depth": cfg.scanning.call_chain_tracking.max_chain_depth},
                "context_isolation": {"enabled": cfg.scanning.context_isolation.enabled, "pollution_threshold": cfg.scanning.context_isolation.pollution_threshold},
                "trust_boundary": {"enabled": cfg.scanning.trust_boundary.enabled, "lateral_movement_threshold": cfg.scanning.trust_boundary.lateral_movement_threshold},
            },
            "privilege_escalation": {"rules_file": cfg.privilege_escalation.rules_file},
            "reports": {"output_dir": cfg.reports.output_dir, "max_findings": cfg.reports.max_findings},
        }
        typer.echo(json.dumps(config_dict, ensure_ascii=False, indent=2, default=str))
    else:
        # YAML format output
        import io
        stream = io.StringIO()
        yaml.dump({
            "app": {
                "api_key": "***" if cfg.app.api_key else "",
                "log_level": cfg.app.log_level,
                "scan_timeout": cfg.app.scan_timeout,
                "default_risk_threshold": cfg.app.default_risk_threshold,
                "enable_webhook": cfg.app.enable_webhook,
            },
            "database": {
                "path": cfg.database.path,
                "backup_enabled": cfg.database.backup_enabled,
            },
            "scanning": {
                "attack_surface": {"enabled": cfg.scanning.attack_surface.enabled, "max_tools": cfg.scanning.attack_surface.max_tools},
                "injection_detection": {"enabled": cfg.scanning.injection_detection.enabled, "bypass_threshold": cfg.scanning.injection_detection.bypass_threshold},
                "call_chain_tracking": {"enabled": cfg.scanning.call_chain_tracking.enabled, "max_chain_depth": cfg.scanning.call_chain_tracking.max_chain_depth},
                "context_isolation": {"enabled": cfg.scanning.context_isolation.enabled, "pollution_threshold": cfg.scanning.context_isolation.pollution_threshold},
                "trust_boundary": {"enabled": cfg.scanning.trust_boundary.enabled, "lateral_movement_threshold": cfg.scanning.trust_boundary.lateral_movement_threshold},
            },
            "privilege_escalation": {"rules_file": cfg.privilege_escalation.rules_file},
            "reports": {"output_dir": cfg.reports.output_dir, "max_findings": cfg.reports.max_findings},
        }, stream, allow_unicode=True, default_flow_style=False)
        typer.echo(stream.getvalue())


# ---------------------------------------------------------------------------
# config validate
# ---------------------------------------------------------------------------

@config_app.command("validate")
def config_validate(
    config_path: Annotated[
        Optional[str],
        typer.Option("--config", "-c", help="配置文件路径（默认 config.yaml）")
    ] = None,
    api_url: Annotated[
        Optional[str],
        typer.Option("--api-url", help="API服务URL（默认使用CLI模式）")
    ] = None,
):
    """验证配置文件语法和完整性。

    支持两种模式：
    - CLI模式（默认）：直接使用Python解析YAML文件
    - API模式：通过API服务验证配置文件

    示例：
        python -m agent_security_boundary_scanner config validate
        python -m agent_security_boundary_scanner config validate --config config.yaml
        python -m agent_security_boundary_scanner config validate --api-url http://localhost:8000
    """
    if api_url:
        _config_validate_via_api(api_url, config_path)
    else:
        _config_validate_via_cli(config_path)


def _config_validate_via_api(api_url: str, config_path: Optional[str]):
    """Execute config validation via API."""
    payload = {}
    if config_path:
        payload["config_path"] = config_path

    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(f"{api_url}/config/validate", json=payload)
            response.raise_for_status()
            result = response.json()

            typer.echo("\n" + "=" * 60)
            typer.secho("  配置文件验证报告", fg=typer.colors.CYAN, bold=True)
            typer.echo("=" * 60)
            typer.echo(f"\n配置文件: {result['config_path']}")
            typer.echo(f"解析状态: {'成功' if result['valid'] else '失败'}")

            if result["errors"]:
                typer.secho(f"\n错误 ({len(result['errors'])}):", fg=typer.colors.RED, bold=True)
                for err in result["errors"]:
                    typer.echo(f"  ✗ {err}")

            if result["warnings"]:
                typer.secho(f"\n警告 ({len(result['warnings'])}):", fg=typer.colors.YELLOW, bold=True)
                for warn in result["warnings"]:
                    typer.echo(f"  ! {warn}")

            if result["valid"]:
                typer.secho("\n配置验证通过", fg=typer.colors.GREEN)
            else:
                typer.secho("\n配置验证失败", fg=typer.colors.RED)
                raise typer.Exit(1)

    except httpx.HTTPError as e:
        typer.secho(f"API请求失败: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)


def _config_validate_via_cli(config_path: Optional[str]):
    """Execute config validation via CLI (direct Python execution)."""
    path = config_path or "config.yaml"
    config_file = Path(path)

    errors: list[str] = []
    warnings: list[str] = []

    # Check file exists
    if not config_file.exists():
        typer.secho(f"配置文件不存在: {path}", fg=typer.colors.RED)
        typer.secho(" 请使用 --config 指定配置文件，或确保 config.yaml 存在于当前目录", fg=typer.colors.YELLOW)
        raise typer.Exit(1)

    # Try to parse YAML
    try:
        with open(config_file, "r", encoding="utf-8") as f:
            yaml_data = yaml.safe_load(f)
        if yaml_data is None:
            yaml_data = {}
    except yaml.YAMLError as e:
        typer.secho(f"YAML语法错误: {e}", fg=typer.colors.RED)
        raise typer.Exit(1)

    # Validate required sections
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
        valid_modules = ["attack_surface", "injection_detection", "call_chain_tracking", "context_isolation", "trust_boundary"]
        for key in scan_data:
            if key not in valid_modules:
                warnings.append(f"未知扫描模块配置: {key}")

    # Check data directory
    data_dir = Path("data")
    if not data_dir.exists():
        warnings.append("data/ 目录不存在，部分功能可能无法正常工作")

    # Validate tool whitelist path if specified
    if yaml_data.get("tool_whitelist"):
        # tool_whitelist is a list, not a path - no validation needed
        pass

    # Report results
    typer.echo("\n" + "=" * 60)
    typer.secho("  配置文件验证报告", fg=typer.colors.CYAN, bold=True)
    typer.echo("=" * 60)
    typer.echo(f"\n配置文件: {path}")
    typer.echo(f"解析状态: 成功")

    if errors:
        typer.secho(f"\n错误 ({len(errors)}):", fg=typer.colors.RED, bold=True)
        for err in errors:
            typer.echo(f"  ✗ {err}")
        typer.secho("\n配置验证失败", fg=typer.colors.RED)
        raise typer.Exit(1)

    if warnings:
        typer.secho(f"\n警告 ({len(warnings)}):", fg=typer.colors.YELLOW, bold=True)
        for warn in warnings:
            typer.echo(f"  ! {warn}")

    typer.secho("\n配置验证通过", fg=typer.colors.GREEN)


# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------

def main():
    """Main entry point when run as module: python -m agent_security_boundary_scanner."""
    app()


if __name__ == "__main__":
    main()