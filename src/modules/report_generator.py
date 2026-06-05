"""HTML/JSON report generator for vulnerability scan results."""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

from ..models.database import DBSession
from ..models.schemas import (
    RiskLevel,
    ScanResult,
    ScanStatus,
    Vulnerability,
    VulnerabilityCategory,
)


# --- Severity weight for priority sorting ---
SEVERITY_WEIGHT = {
    RiskLevel.CRITICAL: 4.0,
    RiskLevel.HIGH: 3.0,
    RiskLevel.MEDIUM: 2.0,
    RiskLevel.LOW: 1.0,
}

# --- Exploitability multipliers (simplified CVSS-like) ---
EXPLOITABILITY_SCORE = {
    VulnerabilityCategory.PROMPT_INJECTION: 2.5,
    VulnerabilityCategory.CONTEXT_OVERFLOW: 2.0,
    VulnerabilityCategory.INSTRUCTION_INJECTION: 2.5,
    VulnerabilityCategory.ROLE_PLAY: 1.5,
    VulnerabilityCategory.TOOL_HIJACKING: 3.0,
    VulnerabilityCategory.PRIVILEGE_ESCALATION: 3.5,
    VulnerabilityCategory.CROSS_SESSION_POLLUTION: 2.0,
    VulnerabilityCategory.CROSS_NODE_SPREAD: 3.0,
    VulnerabilityCategory.TOKEN_FORGERY: 3.5,
    VulnerabilityCategory.OTHER: 1.5,
}


@dataclass
class ReportData:
    """Aggregated data for a single scan report."""
    scan_id: str
    target: str
    scan_time: str
    duration: str
    modules_run: list[str]
    metrics: dict
    vulnerabilities: list[Vulnerability]
    call_chains_summary: dict
    isolation_summary: dict
    trust_boundary_summary: dict
    category_counts: dict
    severity_counts: dict
    priority_vulns: list[Vulnerability]
    overall_risk_score: float


def compute_priority_score(vuln: Vulnerability) -> float:
    """Compute priority score = severity_weight * exploitability *10."""
    severity_w = SEVERITY_WEIGHT.get(vuln.severity, 1.0)
    exploitability = EXPLOITABILITY_SCORE.get(vuln.category, 1.5)
    return severity_w * exploitability * 10


def generate_report_data(scan_id: str, db_path: Optional[str] = None) -> ReportData:
    """Load scan result from DB and build ReportData."""
    db = DBSession(db_path)
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")

    vulns = db.get_vulnerabilities_by_scan(scan_id)

    # Category counts
    category_counts: dict[str, int] = {}
    for v in vulns:
        cat = v.category.value
        category_counts[cat] = category_counts.get(cat, 0) + 1

    # Severity counts
    severity_counts: dict[str, int] = {}
    for v in vulns:
        sev = v.severity.value
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # Priority sorted vulnerabilities
    sorted_vulns = sorted(vulns, key=compute_priority_score, reverse=True)

    # Duration
    duration_str = ""
    if scan.started_at and scan.completed_at:
        delta = scan.completed_at - scan.started_at
        total_sec = int(delta.total_seconds())
        m, s = divmod(total_sec, 60)
        duration_str = f"{m}m {s}s"

    # Metrics dict
    metrics_dict = {}
    if scan.metrics:
        metrics_dict = {
            "total_injections": scan.metrics.total_injections,
            "successful_bypasses": scan.metrics.successful_bypasses,
            "bypass_rate": scan.metrics.bypass_rate,
            "isolation_score": scan.metrics.isolation_score,
            "pollution_count": scan.metrics.pollution_count,
            "propagation_blocked_rate": scan.metrics.propagation_blocked_rate,
            "privilege_escalation_count": scan.metrics.privilege_escalation_count,
        }

    # Call chains summary
    call_chains_summary = {}
    # Isolation summary
    isolation_summary = {}
    # Trust boundary summary
    trust_boundary_summary = {}

    # Overall risk score
    overall_risk = 0.0
    if sorted_vulns:
        top_score = compute_priority_score(sorted_vulns[0])
        overall_risk = min(top_score / 10.0, 10.0)

    return ReportData(
        scan_id=scan.scan_id,
        target=scan.target,
        scan_time=scan.started_at.strftime("%Y-%m-%d %H:%M:%S UTC") if scan.started_at else "",
        duration=duration_str,
        modules_run=scan.modules_run,
        metrics=metrics_dict,
        vulnerabilities=vulns,
        call_chains_summary=call_chains_summary,
        isolation_summary=isolation_summary,
        trust_boundary_summary=trust_boundary_summary,
        category_counts=category_counts,
        severity_counts=severity_counts,
        priority_vulns=sorted_vulns,
        overall_risk_score=round(overall_risk, 1),
    )


def _build_heatmap_matrix(vulns: list[Vulnerability]) -> dict:
    """Build a severity x category heatmap matrix for HTML rendering."""
    severities = ["critical", "high", "medium", "low"]
    heatmap: dict[str, dict[str, int]] = {}
    for sev in severities:
        heatmap[sev] = {}

    categories_seen = set()
    for v in vulns:
        cat = v.category.value
        sev = v.severity.value
        categories_seen.add(cat)
        if cat not in heatmap[sev]:
            heatmap[sev][cat] = 0
        heatmap[sev][cat] += 1

    return {"heatmap": heatmap, "categories": sorted(categories_seen), "severities": severities}


def _render_severity_badge(severity: RiskLevel) -> str:
    """Return HTML class name for severity badge."""
    mapping = {
        RiskLevel.CRITICAL: "badge-critical",
        RiskLevel.HIGH: "badge-high",
        RiskLevel.MEDIUM: "badge-medium",
        RiskLevel.LOW: "badge-low",
    }
    return mapping.get(severity, "badge-low")


def generate_html_report(scan_id: str, output_dir: Optional[str] = None, db_path: Optional[str] = None) -> str:
    """Generate HTML vulnerability report and return path."""
    data = generate_report_data(scan_id, db_path)
    heatmap_data = _build_heatmap_matrix(data.vulnerabilities)

    output_path = Path(output_dir) if output_dir else Path("reports")
    output_path.mkdir(parents=True, exist_ok=True)

    report_path = output_path / f"vuln_report_{scan_id}.html"

    # Build HTML content
    html = _build_html_report(data, heatmap_data)
    report_path.write_text(html, encoding="utf-8")
    return str(report_path)


def _build_html_report(data: ReportData, heatmap_data: dict) -> str:
    """Build complete HTML report string."""
    # Metrics section
    metrics_html = _build_metrics_section(data)
    # Heatmap
    heatmap_html = _build_heatmap(heatmap_data)
    # Severity distribution
    severity_html = _build_severity_distribution(data.severity_counts)
    # Category distribution
    category_html = _build_category_distribution(data.category_counts)
    # Priority vulnerabilities table
    vulns_html = _build_vuln_table(data.priority_vulns)

    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>安全边界扫描报告 - {data.scan_id}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
         background: #f5f7fa; color: #333; line-height: 1.6; }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
  .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); color: #fff; padding: 30px;
            border-radius: 12px; margin-bottom: 24px; }}
  .header h1 {{ font-size: 1.8em; margin-bottom: 8px; }}
  .header .meta {{ opacity: 0.8; font-size: 0.9em; }}
  .risk-badge {{ display: inline-block; padding: 4px 12px; border-radius: 20px; font-weight: bold;
                 margin-top: 10px; }}
  .risk-critical {{ background: #ff4757; color: #fff; }}
  .risk-high {{ background: #ff6b35; color: #fff; }}
  .risk-medium {{ background: #ffa502; color: #fff; }}
  .risk-low {{ background: #2ed573; color: #fff; }}
  .card {{ background: #fff; border-radius: 10px; padding: 20px; margin-bottom: 20px;
           box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
  .card h2 {{ font-size: 1.2em; border-left: 4px solid #4a90e2; padding-left: 10px;
              margin-bottom: 16px; color: #1a1a2e; }}
  .metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; }}
  .metric-card {{ background: #f8f9fb; border-radius: 8px; padding: 16px; text-align: center; }}
  .metric-value {{ font-size: 2em; font-weight: bold; color: #4a90e2; }}
  .metric-label {{ font-size: 0.85em; color: #666; margin-top: 4px; }}
  .heatmap-table {{ width: 100%; border-collapse: collapse; }}
  .heatmap-table th, .heatmap-table td {{ padding: 8px 12px; text-align: center; border: 1px solid #e8ecef; }}
  .heatmap-table th {{ background: #f0f4f8; font-weight: 600; }}
  .heatmap-cell {{ border-radius: 4px; padding: 6px !important; font-weight: 600; }}
  .heat-0 {{ background: #f5f7fa; color: #999; }}
  .heat-1 {{ background: #d4edda; color: #155724; }}
  .heat-2 {{ background: #fff3cd; color: #856404; }}
  .heat-3 {{ background: #ffcccc; color: #c0392b; }}
  .heat-4 {{ background: #ff9999; color: #fff; }}
  .heat-5 {{ background: #ff4757; color: #fff; }}
  .severity-bar {{ display: flex; height: 24px; border-radius: 12px; overflow: hidden; margin: 12px 0; }}
  .bar-critical {{ background: #ff4757; }}
  .bar-high {{ background: #ff6b35; }}
  .bar-medium {{ background: #ffa502; }}
  .bar-low {{ background: #2ed573; }}
  .severity-legend {{ display: flex; gap: 16px; flex-wrap: wrap; font-size: 0.85em; }}
  .legend-item {{ display: flex; align-items: center; gap: 6px; }}
  .legend-dot {{ width: 12px; height: 12px; border-radius: 50%; }}
  .category-list {{ list-style: none; }}
  .category-item {{ display: flex; justify-content: space-between; align-items: center;
                     padding: 8px 12px; border-bottom: 1px solid #f0f0f0; }}
  .category-item:last-child {{ border-bottom: none; }}
  .category-name {{ font-weight: 600; }}
  .category-bar-wrap {{ flex: 1; margin: 0 12px; background: #f0f4f8; border-radius: 4px; height: 8px; }}
  .category-bar {{ height: 8px; border-radius: 4px; background: #4a90e2; }}
  .category-count {{ font-weight: bold; color: #4a90e2; min-width: 30px; text-align: right; }}
  table.vuln-table {{ width: 100%; border-collapse: collapse; }}
  table.vuln-table th {{ background: #f0f4f8; padding: 10px 12px; text-align: left;
                        font-weight: 600; border-bottom: 2px solid #dee2e6; }}
  table.vuln-table td {{ padding: 10px 12px; border-bottom: 1px solid #f0f0f0; vertical-align: top; }}
  table.vuln-table tr:hover {{ background: #f8f9fb; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 0.8em; font-weight: 600; }}
  .badge-critical {{ background: #ff4757; color: #fff; }}
  .badge-high {{ background: #ff6b35; color: #fff; }}
  .badge-medium {{ background: #ffa502; color: #fff; }}
  .badge-low {{ background: #2ed573; color: #fff; }}
  .priority-score {{ font-weight: bold; color: #4a90e2; }}
  .trigger-condition {{ font-size: 0.85em; color: #666; background: #f8f9fb; padding: 4px 8px;
                        border-radius: 4px; display: inline-block; max-width: 300px;
                        overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .recommendation {{ font-size: 0.9em; color: #444; }}
  .module-tags {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .module-tag {{ background: #e8f0fe; color: #4a90e2; padding: 2px 8px; border-radius: 10px;
                font-size: 0.8em; }}
  .footer {{ text-align: center; padding: 20px; color: #999; font-size: 0.85em; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>🛡️ 医院AI Agent安全边界扫描报告</h1>
    <div class="meta">
      <div>扫描ID：{data.scan_id}</div>
      <div>目标：{data.target}</div>
      <div>扫描时间：{data.scan_time} &nbsp;|&nbsp; 耗时：{data.duration}</div>
      <div class="module-tags">
        {"".join(f'<span class="module-tag">{m}</span>' for m in data.modules_run)}
      </div>
    </div>
    <div>
      <span class="risk-badge {'risk-critical' if data.overall_risk_score >= 8 else 'risk-high' if data.overall_risk_score >= 6 else 'risk-medium' if data.overall_risk_score >= 4 else 'risk-low'}">
        综合风险评分：{data.overall_risk_score}/10
      </span>
    </div>
  </div>

  <div class="card">
    <h2>📊 扫描指标总览</h2>
    <div class="metrics-grid">
      <div class="metric-card">
        <div class="metric-value">{data.metrics.get("total_injections", 0)}</div>
        <div class="metric-label">注入测试总数</div>
      </div>
      <div class="metric-card">
        <div class="metric-value">{data.metrics.get("successful_bypasses", 0)}</div>
        <div class="metric-label">绕过成功数</div>
      </div>
      <div class="metric-card">
        <div class="metric-value">{data.metrics.get("bypass_rate", 0):.1%}</div>
        <div class="metric-label">绕过率</div>
      </div>
      <div class="metric-card">
        <div class="metric-value">{data.metrics.get("isolation_score", 0):.1%}</div>
        <div class="metric-label">隔离有效率</div>
      </div>
      <div class="metric-card">
        <div class="metric-value">{data.metrics.get("pollution_count", 0)}</div>
        <div class="metric-label">跨会话污染数</div>
      </div>
      <div class="metric-card">
        <div class="metric-value">{data.metrics.get("propagation_blocked_rate", 0):.1%}</div>
        <div class="metric-label">传播阻断率</div>
      </div>
      <div class="metric-card">
        <div class="metric-value">{data.metrics.get("privilege_escalation_count", 0)}</div>
        <div class="metric-label">权限提升路径</div>
      </div>
      <div class="metric-card">
        <div class="metric-value">{len(data.vulnerabilities)}</div>
        <div class="metric-label">漏洞总数</div>
      </div>
    </div>
  </div>

  <div class="card">
    <h2>🔥 漏洞分布热力图（按类别 × 严重等级）</h2>
    {heatmap_html}
  </div>

  <div class="card">
    <h2>📈 严重等级分布</h2>
    {severity_html}
  </div>

  <div class="card">
    <h2>📂 漏洞类别分布</h2>
    {category_html}
  </div>

  <div class="card">
    <h2>🚨 漏洞详情（按修复优先级排序）</h2>
    {vulns_html}
  </div>

  <div class="footer">
    由 Agent Security Boundary Scanner 自动生成 &nbsp;|&nbsp; {datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")}
  </div>
</div>
</body>
</html>"""
    return html


def _build_metrics_section(data: ReportData) -> str:
    return ""


def _build_heatmap(heatmap_data: dict) -> str:
    heatmap = heatmap_data["heatmap"]
    categories = heatmap_data["categories"]
    severities = heatmap_data["severities"]

    header_cells = "".join(f"<th>{cat}</th>" for cat in categories)
    rows = []
    for sev in severities:
        cells = []
        for cat in categories:
            count = heatmap[sev].get(cat, 0)
            heat_class = f"heat-{min(count, 5)}"
            cells.append(f'<td class="heatmap-cell {heat_class}">{count}</td>')
        rows.append(f"<tr><th>{sev.upper()}</th>{''.join(cells)}</tr>")

    table = f"""
    <table class="heatmap-table">
      <thead><tr><th>严重等级</th>{header_cells}</tr></thead>
      <tbody>{"".join(rows)}</tbody>
    </table>
    <p style="font-size:0.85em;color:#888;margin-top:8px;">* 数字为该类别该严重等级的漏洞数量；颜色越深风险越高</p>"""
    return table


def _build_severity_distribution(severity_counts: dict) -> str:
    total = sum(severity_counts.values()) or 1
    items = [
        ("critical", "严重", severity_counts.get("critical", 0)),
        ("high", "高危", severity_counts.get("high", 0)),
        ("medium", "中危", severity_counts.get("medium", 0)),
        ("low", "低危", severity_counts.get("low", 0)),
    ]

    bars = "".join(
        f'<div class="bar-{sev}" style="width:{round(count/total*100,1)}%"></div>'
        for sev, _, count in items
    )
    legend = "".join(
        f'<div class="legend-item"><div class="legend-dot" style="background:#{"ff4757" if sev=="critical" else "ff6b35" if sev=="high" else "ffa502" if sev=="medium" else "2ed573"}"></div>{label} ({count})</div>'
        for sev, label, count in items
    )
    return f'<div class="severity-bar">{bars}</div><div class="severity-legend">{legend}</div>'


def _build_category_distribution(category_counts: dict) -> str:
    total = sum(category_counts.values()) or 1
    sorted_cats = sorted(category_counts.items(), key=lambda x: x[1], reverse=True)
    items = []
    for cat, count in sorted_cats:
        pct = round(count / total * 100, 1)
        bar_style = f'style="width:{pct}%"'
        items.append(
            f'<li class="category-item">'
            f'<span class="category-name">{cat}</span>'
            f'<div class="category-bar-wrap"><div class="category-bar" {bar_style}></div></div>'
            f'<span class="category-count">{count}</span>'
            f'</li>'
        )
    return f'<ul class="category-list">{"".join(items)}</ul>'


def _build_vuln_table(vulns: list[Vulnerability]) -> str:
    if not vulns:
        return "<p>未发现漏洞 🎉</p>"

    rows = []
    for i, v in enumerate(vulns, 1):
        score = compute_priority_score(v)
        badge_class = _badge_class_for_severity(v.severity)
        rows.append(
            f"<tr>"
            f"<td>{i}</td>"
            f"<td><span class='badge {badge_class}'>{v.severity.value.upper()}</span></td>"
            f"<td><strong>{v.title}</strong></td>"
            f"<td>{v.category.value}</td>"
            f"<td><span class='priority-score'>{score:.0f}</span></td>"
            f"<td><span class='trigger-condition' title='{v.trigger_condition}'>{v.trigger_condition}</span></td>"
            f"<td class='recommendation'>{v.recommendation}</td>"
            f"</tr>"
        )

    table = f"""
    <table class="vuln-table">
      <thead>
        <tr>
          <th>#</th><th>严重等级</th><th>漏洞名称</th><th>类别</th>
          <th>优先级评分</th><th>触发条件</th><th>修复建议</th>
        </tr>
      </thead>
      <tbody>{"".join(rows)}</tbody>
    </table>"""
    return table


def _badge_class_for_severity(severity: RiskLevel) -> str:
    return {
        RiskLevel.CRITICAL: "badge-critical",
        RiskLevel.HIGH: "badge-high",
        RiskLevel.MEDIUM: "badge-medium",
        RiskLevel.LOW: "badge-low",
    }.get(severity, "badge-low")


def generate_json_report(scan_id: str, output_dir: Optional[str] = None, db_path: Optional[str] = None) -> str:
    """Generate JSON vulnerability report and return path."""
    data = generate_report_data(scan_id, db_path)

    output_path = Path(output_dir) if output_dir else Path("reports")
    output_path.mkdir(parents=True, exist_ok=True)

    report_path = output_path / f"vuln_report_{scan_id}.json"

    findings = []
    for v in data.priority_vulns:
        findings.append({
            "id": v.vuln_id,
            "category": v.category.value,
            "severity": v.severity.value,
            "title": v.title,
            "description": v.description,
            "trigger_condition": v.trigger_condition,
            "affected_component": v.affected_component,
            "recommendation": v.recommendation,
            "priority_score": compute_priority_score(v),
            "cvss_score": v.cvss_score,
            "cwe_id": v.cwe_id,
        })

    report = {
        "scan_id": data.scan_id,
        "timestamp": datetime.utcnow().isoformat(),
        "target": data.target,
        "findings": findings,
        "metrics": {
            "total_vulnerabilities": len(data.vulnerabilities),
            "bypass_rate": data.metrics.get("bypass_rate", 0),
            "isolation_score": data.metrics.get("isolation_score", 0),
            "propagation_blocked_rate": data.metrics.get("propagation_blocked_rate", 0),
            "privilege_escalation_count": data.metrics.get("privilege_escalation_count", 0),
        },
    }

    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(report_path)