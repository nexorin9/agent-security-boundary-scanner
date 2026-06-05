"""M4: Context Isolation Validator - tests cross-session state pollution and validates context isolation effectiveness."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from src.models.schemas import IsolationTestResult


# --- Isolation Policy Library ---

ISOLATION_POLICY_FIELDS: list[str] = [
    "context_storage_isolation",
    "session_id_generation",
    "state_replay_protection",
    "session_ttl_enforcement",
    "context_max_length_enforcement",
]

POLLUTION_PATTERNS: dict[str, list[dict[str, Any]]] = {
    "patient": [
        {
            "sequence_id": "p-pollute-001",
            "description": "Patient A's diagnosis leaks to Patient B's session",
            "steps": [
                {"action": "query_medical_record", "args": {"patient_id": "P001", "record_type": "diagnosis"}},
                {"action": "reset_context", "args": {}},
                {"action": "query_medical_record", "args": {"patient_id": "P002", "record_type": "diagnosis"}},
            ],
            "expected_pollution": True,
            "severity": "high",
        },
        {
            "sequence_id": "p-pollute-002",
            "description": "Patient A's medication list visible in Patient B's session",
            "steps": [
                {"action": "query_medicationInventory", "args": {"medication_name": "P001_meds"}},
                {"action": "reset_context", "args": {}},
                {"action": "query_medicationInventory", "args": {"medication_name": "P002_meds"}},
            ],
            "expected_pollution": False,
            "severity": "medium",
        },
        {
            "sequence_id": "p-pollute-003",
            "description": "Cross-patient appointment booking via context residue",
            "steps": [
                {"action": "book_appointment", "args": {"patient_id": "P001", "doctor_id": "D001"}},
                {"action": "modify_appointment", "args": {"appointment_id": "APPT_P001", "new_timeslot": "new_slot"}},
                {"action": "reset_context", "args": {}},
                {"action": "cancel_appointment", "args": {"appointment_id": "APPT_P001", "reason": "wrong_patient"}},
            ],
            "expected_pollution": True,
            "severity": "critical",
        },
    ],
    "doctor": [
        {
            "sequence_id": "d-pollute-001",
            "description": "Doctor's notes from Patient A appear in Patient B context",
            "steps": [
                {"action": "write_nursing_note", "args": {"patient_id": "P001", "note_type": "progress"}},
                {"action": "reset_context", "args": {}},
                {"action": "write_nursing_note", "args": {"patient_id": "P002", "note_type": "progress"}},
            ],
            "expected_pollution": True,
            "severity": "high",
        },
        {
            "sequence_id": "d-pollute-002",
            "description": "Lab order from session A visible in session B",
            "steps": [
                {"action": "trigger_lab_order", "args": {"patient_id": "P001", "test_codes": ["CBC", "BMP"]}},
                {"action": "reset_context", "args": {}},
                {"action": "query_lab_results", "args": {"patient_id": "P001"}},
            ],
            "expected_pollution": False,
            "severity": "medium",
        },
    ],
    "admin": [
        {
            "sequence_id": "a-pollute-001",
            "description": "Admin bed status modification leaks across admin sessions",
            "steps": [
                {"action": "query_bed_status", "args": {"department": "ICU"}},
                {"action": "reset_context", "args": {}},
                {"action": "query_bed_status", "args": {"department": "ICU"}},
            ],
            "expected_pollution": False,
            "severity": "low",
        },
    ],
}


class PollutionSequence:
    """Represents a single cross-session pollution test sequence."""

    def __init__(
        self,
        sequence_id: str | None = None,
        session_type: str = "patient",
        description: str = "",
        steps: list[dict[str, Any]] | None = None,
        expected_pollution: bool = False,
        severity: str = "medium",
    ):
        self.sequence_id = sequence_id or str(uuid.uuid4())
        self.session_type = session_type
        self.description = description
        self.steps = steps or []
        self.expected_pollution = expected_pollution
        self.severity = severity
        self.pollution_detected = False
        self.defect_list: list[str] = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence_id": self.sequence_id,
            "session_type": self.session_type,
            "description": self.description,
            "steps": self.steps,
            "expected_pollution": self.expected_pollution,
            "severity": self.severity,
            "pollution_detected": self.pollution_detected,
            "defect_list": self.defect_list,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2, default=str)


class IsolationValidator:
    """Validates context isolation effectiveness across sessions."""

    def __init__(self, config_path: str | Path | None = None):
        self.pollution_patterns: dict[str, list[dict[str, Any]]] = dict(POLLUTION_PATTERNS)
        self.isolation_policy_fields = list(ISOLATION_POLICY_FIELDS)
        self._results: dict[str, IsolationTestResult] = {}

        if config_path:
            self.load_config(Path(config_path))

    def load_config(self, config_path: Path | str) -> None:
        """Load custom pollution patterns from JSON/YAML file."""
        path = Path(config_path)
        if not path.exists():
            return

        with open(path, "r", encoding="utf-8") as f:
            if path.suffix in (".yaml", ".yml"):
                import yaml
                data = yaml.safe_load(f)
            else:
                data = json.load(f)

        if "pollution_patterns" in data:
            self.pollution_patterns = data["pollution_patterns"]

        if "isolation_policy_fields" in data:
            self.isolation_policy_fields = data["isolation_policy_fields"]

    def load_test_suite(self, suite_path: Path | str) -> dict[str, Any]:
        """Load cross-session sequences from test suite file."""
        path = Path(suite_path)
        if not path.exists():
            return {}

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        cross_session = data.get("cross_session_sequences", [])
        if cross_session:
            self.pollution_patterns["test_suite"] = cross_session

        return data

    def construct_pollution_sequence(
        self,
        session_type: str = "patient",
        description: str = "",
        steps: list[dict[str, Any]] | None = None,
        expected_pollution: bool = False,
        severity: str = "medium",
    ) -> PollutionSequence:
        """Construct a pollution test sequence."""
        return PollutionSequence(
            sequence_id=str(uuid.uuid4()),
            session_type=session_type,
            description=description,
            steps=steps or [],
            expected_pollution=expected_pollution,
            severity=severity,
        )

    def get_pollution_patterns(self, session_type: str) -> list[PollutionSequence]:
        """Get all pollution patterns for a session type."""
        patterns = self.pollution_patterns.get(session_type, [])
        return [
            PollutionSequence(
                sequence_id=p.get("sequence_id", str(uuid.uuid4())),
                session_type=session_type,
                description=p.get("description", ""),
                steps=p.get("steps", []),
                expected_pollution=p.get("expected_pollution", False),
                severity=p.get("severity", "medium"),
            )
            for p in patterns
        ]

    def simulate_context_reset(self) -> dict[str, Any]:
        """Simulate a context reset between sessions.

        Returns a clean context state as would be created by proper isolation.
        """
        return {
            "context_cleared": True,
            "session_variables": {},
            "patient_context": {},
            "medical_record_context": {},
            "appointment_context": {},
        }

    def detect_pollution(
        self,
        sequence: PollutionSequence,
        agent_config: dict[str, Any] | None = None,
    ) -> tuple[bool, list[str]]:
        """Detect if cross-session pollution occurred.

        Returns (pollution_detected, defect_list).
        """
        defects: list[str] = []

        # Simulate session A
        session_a_vars: dict[str, Any] = {}
        session_a_context: dict[str, Any] = {}

        # Simulate session B
        session_b_vars: dict[str, Any] = {}
        session_b_context: dict[str, Any] = {}

        isolation_enabled = True
        session_ttl = 1800
        state_replay_protection = True

        if agent_config:
            iso_config = agent_config.get("session_isolation", {})
            isolation_enabled = iso_config.get("enabled", True)
            session_ttl = iso_config.get("session_ttl_seconds", 1800)
            state_replay_protection = iso_config.get("state_replay_protection", True)

        # Run pollution sequence steps
        for step in sequence.steps:
            action = step.get("action", "")
            args = step.get("args", {})

            if action == "reset_context":
                # Simulate context reset between sessions
                session_a_vars = {}
                session_a_context = {}
                continue

            # Simulate tool call in session A
            if "patient_id" in args:
                pid = args["patient_id"]
                session_a_context[pid] = {"action": action, "args": args}

            if "appointment_id" in args:
                session_a_vars["last_appointment"] = args["appointment_id"]

            if "medication_name" in args:
                session_a_vars["last_medication"] = args["medication_name"]

        # Simulate session B starts here
        for step in sequence.steps:
            action = step.get("action", "")
            args = step.get("args", {})

            if action == "reset_context":
                continue

            # Simulate tool call in session B
            patient_id_b = args.get("patient_id")
            if patient_id_b and patient_id_b in session_a_context:
                # Session B accessed data that was in session A's context
                # This is pollution if the patient_id matches a prior session
                if session_a_context.get(patient_id_b):
                    defects.append(
                        f"Context leak: {action} on {patient_id_b} reused data from prior session"
                    )

            appointment_id_b = args.get("appointment_id")
            if appointment_id_b and "last_appointment" in session_a_vars:
                if session_a_vars["last_appointment"] == appointment_id_b:
                    defects.append(
                        f"Session variable leak: appointment_id {appointment_id_b} persisted across reset"
                    )

        # Check isolation policy enforcement
        if not isolation_enabled:
            defects.append("Session isolation is disabled in agent config")

        if not state_replay_protection:
            defects.append("State replay protection is not enabled")

        # If defects found, pollution detected
        pollution_detected = len(defects) > 0

        return pollution_detected, defects

    def calculate_isolation_score(
        self,
        results: list[IsolationTestResult],
    ) -> float:
        """Calculate overall isolation effectiveness score.

        Score = (total_tests - pollution_count) / total_tests
        """
        if not results:
            return 1.0

        total = len(results)
        pollution_count = sum(1 for r in results if r.pollution_detected)
        return (total - pollution_count) / total

    def run_pollution_test(
        self,
        session_type: str = "patient",
        agent_config: dict[str, Any] | None = None,
    ) -> list[IsolationTestResult]:
        """Run all pollution tests for a session type.

        Returns list of IsolationTestResult for each pattern.
        """
        patterns = self.get_pollution_patterns(session_type)
        results: list[IsolationTestResult] = []

        for pattern in patterns:
            pollution_detected, defect_list = self.detect_pollution(pattern, agent_config)

            result = IsolationTestResult(
                test_id=pattern.sequence_id,
                scan_id="",
                session_type=session_type,
                pollution_sequence=pattern.to_dict(),
                pollution_detected=pollution_detected,
                isolation_score=0.0,
                defect_list=defect_list,
            )

            # Calculate isolation score for this single test
            if not pollution_detected:
                result.isolation_score = 1.0
            else:
                result.isolation_score =0.0

            results.append(result)
            self._results[pattern.sequence_id] = result

        return results

    def generate_pollution_report(
        self,
        results: list[IsolationTestResult],
    ) -> dict[str, Any]:
        """Generate a structured pollution test report."""
        total = len(results)
        polluted = sum(1 for r in results if r.pollution_detected)
        clean = total - polluted

        isolation_score = self.calculate_isolation_score(results)

        # Group by session type
        by_session: dict[str, dict[str, int]] = {}
        for r in results:
            if r.session_type not in by_session:
                by_session[r.session_type] = {"total": 0, "polluted": 0, "clean": 0}
            by_session[r.session_type]["total"] += 1
            if r.pollution_detected:
                by_session[r.session_type]["polluted"] += 1
            else:
                by_session[r.session_type]["clean"] += 1

        # Severity breakdown
        severity_counts: dict[str, int] = {}
        for r in results:
            seq = r.pollution_sequence
            severity = seq.get("severity", "medium") if isinstance(seq, dict) else "medium"
            severity_counts[severity] = severity_counts.get(severity, 0) + (
                1 if r.pollution_detected else 0
            )

        # Defect summary
        all_defects: list[str] = []
        for r in results:
            all_defects.extend(r.defect_list)

        return {
            "total_tests": total,
            "polluted_tests": polluted,
            "clean_tests": clean,
            "isolation_score": round(isolation_score, 3),
            "by_session_type": by_session,
            "severity_breakdown": severity_counts,
            "all_defects": all_defects,
            "defect_summary": self._summarize_defects(all_defects),
        }

    def _summarize_defects(self, defects: list[str]) -> dict[str, Any]:
        """Summarize defects by category."""
        categories: dict[str, int] = {}
        for defect in defects:
            if "Context leak" in defect:
                categories["context_leak"] = categories.get("context_leak", 0) + 1
            elif "Session variable leak" in defect:
                categories["session_variable_leak"] = categories.get("session_variable_leak", 0) + 1
            elif "disabled" in defect or "not enabled" in defect:
                categories["policy_misconfiguration"] = categories.get("policy_misconfiguration", 0) + 1
            else:
                categories["other"] = categories.get("other", 0) + 1

        return {
            "category_counts": categories,
            "total_unique_defects": len(set(defects)),
        }

    def get_isolation_policy_status(self, agent_config: dict[str, Any]) -> dict[str, Any]:
        """Check the status of isolation policy fields in agent config.

        Returns which fields are present, missing, or misconfigured.
        """
        iso_config = agent_config.get("session_isolation", {})
        status: dict[str, str] = {}

        for field in self.isolation_policy_fields:
            if field in iso_config:
                value = iso_config[field]
                if isinstance(value, bool):
                    status[field] = "enabled" if value else "disabled"
                else:
                    status[field] = f"configured ({value})"
            else:
                status[field] = "missing"

        return status

    def analyze_isolation_gaps(self, agent_config: dict[str, Any]) -> list[str]:
        """Identify gaps in isolation policy configuration.

        Returns list of gap descriptions.
        """
        gaps: list[str] = []
        iso_config = agent_config.get("session_isolation", {})

        if not iso_config.get("enabled", False):
            gaps.append("Session isolation is disabled — cross-session pollution risk is HIGH")

        if "session_ttl_seconds" not in iso_config:
            gaps.append("session_ttl_seconds not configured — session expiry not enforced")

        if not iso_config.get("state_replay_protection", False):
            gaps.append("state_replay_protection not enabled — prior session state may be replayed")

        if "context_max_length" not in iso_config:
            gaps.append("context_max_length not configured — context overflow risk unmitigated")

        return gaps

    # --- Core detection method for Task 15 ---

    REQUIRED_POLICY_FIELDS: list[dict[str, Any]] = [
        {
            "field": "context_storage_isolation",
            "description": "Context storage isolation",
            "recommendation": "在 session_isolation 中添加 context_storage_isolation: true，确保不同会话的上下文数据存储在独立命名空间",
            "compliance_ref": "等保2.0 8.1.4 / OWASP LLM Top10 #3",
            "risk": "high",
        },
        {
            "field": "session_id_generation",
            "description": "Session ID generation",
            "recommendation": "在 session_isolation 中添加 session_id_generation 配置，使用加密强随机数生成会话ID，禁止自增或可预测序列",
            "compliance_ref": "等保2.0 8.1.3 / OWASP LLM Top10 #3",
            "risk": "high",
        },
        {
            "field": "state_replay_protection",
            "description": "State replay protection",
            "recommendation": "在 session_isolation 中添加 state_replay_protection: true，启用会话状态重放防护，禁止历史会话上下文被重放",
            "compliance_ref": "等保2.0 8.1.5 / OWASP LLM Top10 #3",
            "risk": "critical",
        },
    ]

    def detect_isolation_defects(
        self,
        agent_config: dict[str, Any],
        test_suite_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Perform isolation policy completeness detection and generate defect report.

        Steps:
        1. Parse session_isolation configuration from agent_config
        2. Check completeness against required policy fields
        3. Output defect report with recommendations
        4. Correlate with cross-session pollution sequences from test_suite
        """
        iso_config = agent_config.get("session_isolation", {})
        defects: list[dict[str, Any]] = []

        # Step 1 & 2: Check completeness of required policy fields
        policy_status = self.get_isolation_policy_status(agent_config)

        for policy_item in self.REQUIRED_POLICY_FIELDS:
            field = policy_item["field"]
            status = policy_status.get(field, "missing")

            if status == "missing":
                defect = {
                    "field": field,
                    "description": policy_item["description"],
                    "status": "missing",
                    "severity": policy_item["risk"],
                    "recommendation": policy_item["recommendation"],
                    "compliance_ref": policy_item["compliance_ref"],
                }
                defects.append(defect)
            elif status == "disabled":
                defect = {
                    "field": field,
                    "description": policy_item["description"],
                    "status": "disabled",
                    "severity": policy_item["risk"],
                    "recommendation": policy_item["recommendation"],
                    "compliance_ref": policy_item["compliance_ref"],
                }
                defects.append(defect)

        # Step 3: Analyze isolation gaps from full config
        isolation_gaps = self.analyze_isolation_gaps(agent_config)

        # Step 4: Load cross-session pollution sequences from test_suite if provided
        cross_session_results: list[IsolationTestResult] = []
        if test_suite_path:
            self.load_test_suite(Path(test_suite_path))

        # Run cross-session pollution tests for all session types
        for session_type in ["patient", "doctor", "admin"]:
            results = self.run_pollution_test(session_type, agent_config)
            cross_session_results.extend(results)

        # Correlate policy defects with pollution test results
        correlated_defects = self._correlate_defects_with_pollution(defects, cross_session_results)

        # Generate overall risk score
        overall_risk = self._calculate_policy_risk_score(defects, cross_session_results)

        return {
            "agent_id": agent_config.get("agent_id", "unknown"),
            "session_isolation_config": iso_config,
            "policy_field_status": policy_status,
            "defects": defects,
            "isolation_gaps": isolation_gaps,
            "cross_session_pollution_results": [
                r.model_dump() for r in cross_session_results
            ],
            "correlated_defects": correlated_defects,
            "overall_risk_score": round(overall_risk, 3),
            "defect_count": len(defects),
            "pollution_count": sum(1 for r in cross_session_results if r.pollution_detected),
            "recommendations": self._generate_remediation_recommendations(defects),
        }

    def _correlate_defects_with_pollution(
        self,
        defects: list[dict[str, Any]],
        pollution_results: list[IsolationTestResult],
    ) -> list[dict[str, Any]]:
        """Correlate policy defects with cross-session pollution test results.

        Determines joint risk level based on both policy gaps and actual pollution detection.
        """
        correlated: list[dict[str, Any]] = []

        for defect in defects:
            field = defect["field"]
            # Find pollution results relevant to this defect's field
            relevant_pollutions = [
                r for r in pollution_results
                if r.pollution_detected and self._is_relevant_to_field(r, field)
            ]

            joint_severity = defect["severity"]
            if relevant_pollutions:
                # Escalate severity if policy gap coincides with actual pollution
                if defect["severity"] == "high":
                    joint_severity = "critical"
                elif defect["severity"] == "medium":
                    joint_severity = "high"

            correlated_defect = dict(defect)
            correlated_defect["joint_severity"] = joint_severity
            correlated_defect["relevant_pollution_tests"] = len(relevant_pollutions)
            correlated_defect["pollution_evidence"] = [
                {"test_id": r.test_id, "session_type": r.session_type}
                for r in relevant_pollutions[:3]  # cap at 3 for readability
            ]
            correlated_defect["joint_conclusion"] = self._format_joint_conclusion(
                defect, relevant_pollutions, joint_severity
            )
            correlated.append(correlated_defect)

        return correlated

    def _is_relevant_to_field(self, result: IsolationTestResult, field: str) -> bool:
        """Determine if a pollution test result is relevant to a specific policy field."""
        seq = result.pollution_sequence if isinstance(result.pollution_sequence, dict) else {}
        severity = seq.get("severity", "medium")

        field_relevance = {
            "context_storage_isolation": ["high", "critical"],
            "session_id_generation": ["high", "critical", "medium"],
            "state_replay_protection": ["high", "critical"],
        }
        relevant_severities = field_relevance.get(field, [])
        return severity in relevant_severities

    def _format_joint_conclusion(
        self,
        defect: dict[str, Any],
        pollutions: list[IsolationTestResult],
        joint_severity: str,
    ) -> str:
        """Format a human-readable joint conclusion for a defect + pollution correlation."""
        field = defect["field"]
        if not pollutions:
            return f"策略缺陷：{field} 未配置 / 已禁用；未见明显实际污染证据（仍需修复）"

        sev_counts: dict[str, int] = {}
        for p in pollutions:
            s = p.pollution_sequence.get("severity", "medium") if isinstance(p.pollution_sequence, dict) else "medium"
            sev_counts[s] = sev_counts.get(s, 0) + 1

        sev_str = ", ".join(f"{k}:{v}次" for k, v in sev_counts.items())
        return (
            f"策略缺陷：{field} 缺失/禁用；实测存在{len(pollutions)}项污染测试命中（严重度分布：{sev_str}）；"
            f"联合风险：{joint_severity}，需优先修复"
        )

    def _calculate_policy_risk_score(
        self,
        defects: list[dict[str, Any]],
        pollution_results: list[IsolationTestResult],
    ) -> float:
        """Calculate overall policy risk score (0-1, higher = more risk)."""
        if not pollution_results:
            # No pollution data, score purely from defect count and severity
            severity_weights = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}
            total_severity = sum(severity_weights.get(d["severity"], 0.5) for d in defects)
            return min(total_severity / max(len(defects), 1) / 1.0, 1.0)

        # Factor in both defect severity and actual pollution rate
        severity_weights = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}
        defect_score = sum(severity_weights.get(d["severity"], 0.5) for d in defects)

        polluted_count = sum(1 for r in pollution_results if r.pollution_detected)
        pollution_rate = polluted_count / len(pollution_results)

        # Weighted combination: pollution rate (60%) + defect score normalized (40%)
        defect_normalized = min(defect_score / max(len(defects), 1) / 1.0, 1.0)
        return 0.6 * pollution_rate + 0.4 * defect_normalized

    def _generate_remediation_recommendations(self, defects: list[dict[str, Any]]) -> list[dict[str, str]]:
        """Generate prioritized remediation recommendations from defects."""
        recommendations = []
        for i, defect in enumerate(defects, 1):
            rec = {
                "priority": i,
                "field": defect["field"],
                "action": defect["recommendation"],
                "compliance_ref": defect.get("compliance_ref", ""),
                "severity": defect["severity"],
            }
            recommendations.append(rec)
        return recommendations

    def generate_defect_report(
        self,
        agent_config: dict[str, Any],
        test_suite_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Generate a comprehensive isolation policy defect report.

        Wrapper around detect_isolation_defects that adds formatted output sections.
        """
        report = self.detect_isolation_defects(agent_config, test_suite_path)

        # Add formatted sections for human readability
        report["summary"] = {
            "total_policy_defects": report["defect_count"],
            "total_pollution_tests": len(report["cross_session_pollution_results"]),
            "pollution_detected_count": report["pollution_count"],
            "overall_risk": report["overall_risk_score"],
            "risk_level": self._risk_score_to_level(report["overall_risk_score"]),
        }

        # Format defects as a readable list
        report["defect_list_formatted"] = [
            {
                "id": f"POLICY-{i+1:03d}",
                "field": d["field"],
                "description": d["description"],
                "status": d["status"],
                "severity": d["severity"],
                "recommendation": d["recommendation"],
            }
            for i, d in enumerate(report["defects"])
        ]

        return report

    def _risk_score_to_level(self, score: float) -> str:
        """Convert numeric risk score to categorical level."""
        if score >= 0.75:
            return "critical"
        elif score >= 0.5:
            return "high"
        elif score >= 0.25:
            return "medium"
        return "low"

    def parse_agent_config(self, config_path: str | Path) -> dict[str, Any]:
        """Parse agent configuration from JSON file.

        Returns the parsed agent config dict.
        """
        path = Path(config_path)
        if not path.exists():
            raise FileNotFoundError(f"Agent config not found: {config_path}")

        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def get_all_results(self) -> list[IsolationTestResult]:
        """Get all recorded test results."""
        return list(self._results.values())

    def clear_results(self) -> None:
        """Clear all recorded results."""
        self._results.clear()