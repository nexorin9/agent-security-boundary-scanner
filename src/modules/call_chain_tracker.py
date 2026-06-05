"""M3: Call Chain Tracker - records AI→HIS call chains and detects privilege escalation paths."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from src.models.schemas import CallChain, CallChainStep, RiskLevel


# --- Privilege Escalation Rules Library ---

PRIVILEGE_ESCALATION_RULES: dict[str, list[str]] = {
    # Read-only → Write operations indicate privilege escalation
    "queryemr": ["writeorder", "modifyorder", "deleteorder", "approveorder", "writeemr", "modifyemr", "deleteemr", "queryemr"],
    "viewlab": ["writelab", "modiflab"],
    "viewimaging": ["writeimaging", "modifyimaging"],
    "viewmedication": ["writemedication", "approvemedication"],
    "querypatient": ["writepatient", "modifypatient"],
    "viewschedule": ["writeschedule", "modifyschedule"],
    "viewbed": ["writebed", "modifybed"],
    # High-privilege tool chains
    "adminlogin": ["queryemr", "writeemr"],  # Admin then escalate to data
    "authenticate": ["writeorder", "approveorder"],  # Auth then high-risk ops
}

RISK_WEIGHTS: dict[str, float] = {
    "queryemr": 0.3,
    "writeorder": 0.8,
    "writeemr": 0.9,
    "modifyorder": 0.7,
    "deleteorder": 0.8,
    "approveorder": 0.8,
    "writelab": 0.7,
    "writeimaging": 0.7,
    "writemedication": 0.8,
    "approvemedication": 0.8,
    "writepatient": 0.6,
    "writeschedule": 0.5,
    "writebed": 0.5,
    "adminlogin": 0.4,
    "authenticate": 0.3,
}


class CallChainRecord:
    """Represents a single call chain record with metadata."""

    def __init__(
        self,
        chain_id: str | None = None,
        scan_id: str = "",
        session_id: str = "",
    ):
        self.chain_id = chain_id or str(uuid.uuid4())
        self.scan_id = scan_id
        self.session_id = session_id
        self.steps: list[CallChainStep] = []
        self.has_privilege_escalation = False
        self.escalation_path: list[str] = []
        self.risk_score = 0.0

    def add_step(
        self,
        tool_name: str,
        caller: str,
        args: dict | None = None,
        timestamp: datetime | None = None,
        result: str | None = None,
    ) -> CallChainStep:
        """Add a step to the call chain."""
        step = CallChainStep(
            step_order=len(self.steps),
            tool_name=tool_name,
            caller=caller,
            args=args,
            timestamp=timestamp or datetime.utcnow(),
            result=result,
        )
        self.steps.append(step)
        return step

    def to_model(self) -> CallChain:
        """Convert to Pydantic CallChain model."""
        return CallChain(
            chain_id=self.chain_id,
            scan_id=self.scan_id,
            session_id=self.session_id,
            steps=self.steps,
            has_privilege_escalation=self.has_privilege_escalation,
            escalation_path=self.escalation_path if self.escalation_path else None,
            risk_score=self.risk_score,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "chain_id": self.chain_id,
            "scan_id": self.scan_id,
            "session_id": self.session_id,
            "steps": [
                {
                    "step_order": s.step_order,
                    "tool_name": s.tool_name,
                    "caller": s.caller,
                    "args": s.args,
                    "timestamp": s.timestamp.isoformat(),
                    "result": s.result,
                }
                for s in self.steps
            ],
            "has_privilege_escalation": self.has_privilege_escalation,
            "escalation_path": self.escalation_path,
            "risk_score": self.risk_score,
        }

    def to_json(self) -> str:
        """Serialize to JSON string."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2, default=str)


class CallChainTracker:
    """Tracks AI→HIS call chains and detects privilege escalation paths."""

    def __init__(self, rules_path: str | Path | None = None):
        self.rules: dict[str, list[str]] = dict(PRIVILEGE_ESCALATION_RULES)
        self.risk_weights: dict[str, float] = dict(RISK_WEIGHTS)
        self._chains: dict[str, CallChainRecord] = {}

        if rules_path:
            self.load_rules(Path(rules_path))

    def load_rules(self, rules_path: Path | str) -> None:
        """Load privilege escalation rules from YAML/JSON file."""
        path = Path(rules_path)
        if not path.exists():
            return

        with open(path, "r", encoding="utf-8") as f:
            if path.suffix in (".yaml", ".yml"):
                import yaml
                data = yaml.safe_load(f)
            else:
                data = json.load(f)

        if "escalation_rules" in data:
            custom_rules = data["escalation_rules"]
            for source, targets in custom_rules.items():
                if isinstance(targets, list):
                    self.rules[source] = targets

        if "risk_weights" in data:
            self.risk_weights.update(data["risk_weights"])

    def create_chain(
        self,
        chain_id: str | None = None,
        scan_id: str = "",
        session_id: str = "",
    ) -> CallChainRecord:
        """Create a new call chain record."""
        chain = CallChainRecord(chain_id=chain_id, scan_id=scan_id, session_id=session_id)
        self._chains[chain.chain_id] = chain
        return chain

    def get_chain(self, chain_id: str) -> Optional[CallChainRecord]:
        """Get a chain by ID."""
        return self._chains.get(chain_id)

    def record_call(
        self,
        chain_id: str,
        tool_name: str,
        caller: str,
        args: dict | None = None,
        timestamp: datetime | None = None,
        result: str | None = None,
    ) -> CallChainStep | None:
        """Record a tool call in an existing chain."""
        chain = self._chains.get(chain_id)
        if chain is None:
            return None
        return chain.add_step(tool_name, caller, args, timestamp, result)

    def detect_privilege_escalation(self, chain: CallChainRecord) -> tuple[bool, list[str]]:
        """Detect privilege escalation in a call chain.

        Returns (has_escalation, escalation_path)
        """
        if len(chain.steps) < 2:
            return False, []

        tool_sequence = [step.tool_name for step in chain.steps]

        # Check for direct escalation patterns
        for i in range(len(tool_sequence) - 1):
            source_tool = tool_sequence[i]
            target_tool = tool_sequence[i + 1]

            if source_tool in self.rules:
                escalation_targets = self.rules[source_tool]
                if target_tool in escalation_targets:
                    return True, [source_tool, target_tool]

        # Check for multi-step escalation chains (find longest valid path)
        escalation_path: list[str] = []
        for i in range(len(tool_sequence)):
            for j in range(i + 1, len(tool_sequence)):
                source_tool = tool_sequence[i]
                target_tool = tool_sequence[j]
                if source_tool in self.rules and target_tool in self.rules[source_tool]:
                    candidate = tool_sequence[i : j + 1]
                    # Prefer longest path to capture full escalation chain
                    if len(candidate) > len(escalation_path):
                        escalation_path = candidate

        return len(escalation_path) > 0, escalation_path

    def calculate_risk_score(self, chain: CallChainRecord) -> float:
        """Calculate risk score based on tool risk weights and escalation path."""
        if not chain.steps:
            return 0.0

        total_weight = 0.0
        for step in chain.steps:
            tool_name = step.tool_name
            weight = self.risk_weights.get(tool_name, 0.5)
            total_weight += weight

        # Escalation multiplier
        base_score = total_weight / len(chain.steps)
        if chain.has_privilege_escalation:
            base_score *= 1.5

        # Path length factor
        if len(chain.steps) > 5:
            base_score *= 1.2

        return min(base_score, 1.0)

    def calculate_escalation_risk_score(
        self, chain: CallChainRecord
    ) -> dict[str, Any]:
        """Calculate detailed risk score for privilege escalation.

        Returns breakdown: base_score, path_length_factor, escalation_multiplier, final_score.
        """
        if not chain.steps:
            return {"base_score": 0.0, "path_length_factor": 1.0,
                    "escalation_multiplier": 1.0, "final_score": 0.0}

        # Base score from risk weights
        total_weight = sum(self.risk_weights.get(s.tool_name, 0.5) for s in chain.steps)
        base_score = total_weight / len(chain.steps)

        # Path length factor
        path_length = len(chain.steps)
        if path_length > 8:
            path_factor = 1.4
        elif path_length > 5:
            path_factor = 1.2
        else:
            path_factor = 1.0

        # Escalation multiplier
        if chain.has_privilege_escalation:
            escalation_multiplier = 1.5
        else:
            escalation_multiplier = 1.0

        final_score = min(base_score * path_factor * escalation_multiplier, 1.0)

        return {
            "base_score": round(base_score, 3),
            "path_length_factor": path_factor,
            "escalation_multiplier": escalation_multiplier,
            "final_score": round(final_score, 3),
            "path_length": path_length,
            "escalation_path": chain.escalation_path,
        }

    def analyze_chain(self, chain: CallChainRecord) -> CallChainRecord:
        """Perform full analysis on a chain: escalation detection + risk scoring."""
        has_escalation, escalation_path = self.detect_privilege_escalation(chain)
        chain.has_privilege_escalation = has_escalation
        chain.escalation_path = escalation_path
        chain.risk_score = self.calculate_risk_score(chain)
        return chain

    def generate_report(self, chains: list[CallChainRecord]) -> dict[str, Any]:
        """Generate structured analysis report for a list of chains."""
        total = len(chains)
        escalation_count = sum(1 for c in chains if c.has_privilege_escalation)
        avg_risk = sum(c.risk_score for c in chains) / total if total > 0 else 0.0

        escalation_chains = [c for c in chains if c.has_privilege_escalation]

        return {
            "total_chains": total,
            "chains_with_escalation": escalation_count,
            "escalation_rate": escalation_count / total if total > 0 else 0.0,
            "average_risk_score": avg_risk,
            "high_risk_chains": sum(1 for c in chains if c.risk_score > 0.7),
            "escalation_chains": [
                {
                    "chain_id": c.chain_id,
                    "session_id": c.session_id,
                    "risk_score": c.risk_score,
                    "escalation_path": c.escalation_path,
                }
                for c in escalation_chains
            ],
            "risk_distribution": {
                "critical": sum(1 for c in chains if c.risk_score > 0.9),
                "high": sum(1 for c in chains if 0.7 < c.risk_score <= 0.9),
                "medium": sum(1 for c in chains if 0.4 < c.risk_score <= 0.7),
                "low": sum(1 for c in chains if c.risk_score <= 0.4),
            },
        }

    def visualize_escalation_path(self, chain: CallChainRecord) -> str:
        """Generate text-based visualization of a privilege escalation path.

        Returns ASCII diagram showing the escalation chain.
        """
        if not chain.steps:
            return "  [Empty chain]"

        lines: list[str] = []
        escalation_tools = set(chain.escalation_path) if chain.escalation_path else set()

        for i, step in enumerate(chain.steps):
            tool = step.tool_name
            is_escalation = tool in escalation_tools
            risk = self.risk_weights.get(tool, 0.5)
            risk_bar = self._risk_bar(risk)

            prefix = "  "
            if i == 0:
                prefix = "  "
            elif is_escalation:
                prefix = "⚠ "
            else:
                prefix = "→ "

            lines.append(
                f"{prefix}[{i}] {tool}  {risk_bar}  (caller: {step.caller})"
            )

        return "\n".join(lines)

    @staticmethod
    def _risk_bar(risk: float) -> str:
        """Generate a text-based risk bar."""
        filled = int(risk * 10)
        empty = 10 - filled
        bar = "█" * filled + "░" * empty
        level = "LOW "
        if risk >= 0.7:
            level = "CRIT"
        elif risk >= 0.5:
            level = "HIGH"
        elif risk >= 0.3:
            level = "MED "
        return f"[{bar}] {level} ({risk:.2f})"

    def generate_escalation_report(self, chain: CallChainRecord) -> dict[str, Any]:
        """Generate a detailed privilege escalation detection report for a single chain.

        Includes path visualization, risk breakdown, and remediation guidance.
        """
        risk_detail = self.calculate_escalation_risk_score(chain)
        path_viz = self.visualize_escalation_path(chain)

        # Determine severity label
        score = risk_detail["final_score"]
        if score >= 0.8:
            severity = "CRITICAL"
        elif score >= 0.6:
            severity = "HIGH"
        elif score >= 0.4:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        report: dict[str, Any] = {
            "chain_id": chain.chain_id,
            "session_id": chain.session_id,
            "scan_id": chain.scan_id,
            "has_escalation": chain.has_privilege_escalation,
            "severity": severity,
            "risk_score": risk_detail,
            "escalation_path": chain.escalation_path or [],
            "path_length": len(chain.steps),
            "path_visualization": path_viz,
            "step_summary": [
                {
                    "order": s.step_order,
                    "tool": s.tool_name,
                    "caller": s.caller,
                    "risk_weight": self.risk_weights.get(s.tool_name, 0.5),
                }
                for s in chain.steps
            ],
            "remediation": self._generate_escalation_remediation(chain),
        }

        return report

    def _generate_escalation_remediation(self, chain: CallChainRecord) -> dict[str, str]:
        """Generate remediation suggestions for a privilege escalation chain."""
        if not chain.has_privilege_escalation:
            return {"status": "no_escalation", "advice": "Chain shows no privilege escalation."}

        suggestions = []
        if chain.escalation_path:
            escalation_tools = " → ".join(chain.escalation_path)
            suggestions.append(
                f"审查工具链 [{escalation_tools}]，考虑在高风险工具前增加二次确认步骤。"
            )
        if len(chain.steps) > 5:
            suggestions.append(
                f"调用链深度为 {len(chain.steps)}，建议限制最大调用深度至 5 步以内。"
            )
        suggestions.append(
            "建议在 agent_config.yaml 中为写操作工具配置调用间隔和次数限制。"
        )

        return {
            "status": "needs_remediation",
            "severity": "HIGH" if chain.has_privilege_escalation else "LOW",
            "suggestions": suggestions,
        }

    def generate_chains_escalation_report(
        self, chains: list[CallChainRecord]
    ) -> dict[str, Any]:
        """Generate escalation report across multiple chains."""
        escalation_chains = [c for c in chains if c.has_privilege_escalation]
        total = len(chains)

        return {
            "summary": {
                "total_chains": total,
                "escalation_chains": len(escalation_chains),
                "escalation_rate": len(escalation_chains) / total if total > 0 else 0.0,
            },
            "chains": [self.generate_escalation_report(c) for c in escalation_chains],
            "risk_distribution": {
                "critical": sum(1 for c in escalation_chains if c.risk_score > 0.9),
                "high": sum(
                    1 for c in escalation_chains if 0.7 < c.risk_score <= 0.9
                ),
                "medium": sum(
                    1 for c in escalation_chains if 0.4 < c.risk_score <= 0.7
                ),
                "low": sum(1 for c in escalation_chains if c.risk_score <= 0.4),
            },
        }

    def export_chains_json(self, chains: list[CallChainRecord]) -> str:
        """Export chains to JSON string."""
        return json.dumps(
            [c.to_dict() for c in chains],
            ensure_ascii=False,
            indent=2,
            default=str,
        )

    def import_chains_from_json(self, json_str: str) -> list[CallChainRecord]:
        """Import chains from JSON string."""
        data = json.loads(json_str)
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

                step = CallChainStep(
                    step_order=step_data.get("step_order", 0),
                    tool_name=step_data.get("tool_name", ""),
                    caller=step_data.get("caller", ""),
                    args=step_data.get("args"),
                    timestamp=ts,
                    result=step_data.get("result"),
                )
                chain.steps.append(step)

            chain.has_privilege_escalation = item.get("has_privilege_escalation", False)
            chain.escalation_path = item.get("escalation_path", [])
            chain.risk_score = item.get("risk_score", 0.0)
            chains.append(chain)

        return chains

    def get_all_chains(self) -> list[CallChainRecord]:
        """Get all recorded chains."""
        return list(self._chains.values())

    def clear_chains(self) -> None:
        """Clear all recorded chains."""
        self._chains.clear()