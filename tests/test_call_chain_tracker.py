"""Tests for M3 Call Chain Tracker - privilege escalation detection."""
from __future__ import annotations

from datetime import datetime

import pytest

from src.modules.call_chain_tracker import (
    PRIVILEGE_ESCALATION_RULES,
    RISK_WEIGHTS,
    CallChainRecord,
    CallChainTracker,
)


class TestPrivilegeEscalationRules:
    """Test that privilege escalation rules are correctly defined."""

    def test_rules_loaded(self):
        assert "queryemr" in PRIVILEGE_ESCALATION_RULES
        assert "writeorder" in PRIVILEGE_ESCALATION_RULES["queryemr"]

    def test_risk_weights_defined(self):
        assert RISK_WEIGHTS["queryemr"] == 0.3
        assert RISK_WEIGHTS["writeorder"] == 0.8
        assert 0.0 <= RISK_WEIGHTS["queryemr"] <= 1.0


class TestCallChainRecord:
    """Test CallChainRecord creation and step management."""

    def test_create_chain(self):
        chain = CallChainRecord(chain_id="test-001", scan_id="scan-1", session_id="sess-1")
        assert chain.chain_id == "test-001"
        assert chain.scan_id == "scan-1"
        assert chain.session_id == "sess-1"
        assert len(chain.steps) == 0

    def test_add_step(self):
        chain = CallChainRecord()
        step = chain.add_step(
            tool_name="queryemr",
            caller="patient_portal",
            args={"patient_id": "P001"},
            timestamp=datetime.utcnow(),
        )
        assert step.tool_name == "queryemr"
        assert step.step_order == 0
        assert len(chain.steps) == 1

    def test_multi_step_chain(self):
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai_agent")
        chain.add_step(tool_name="writeorder", caller="ai_agent")
        assert len(chain.steps) == 2
        assert chain.steps[0].tool_name == "queryemr"
        assert chain.steps[1].tool_name == "writeorder"

    def test_to_dict(self):
        chain = CallChainRecord(chain_id="test-002")
        chain.add_step(tool_name="queryemr", caller="test")
        d = chain.to_dict()
        assert d["chain_id"] == "test-002"
        assert len(d["steps"]) == 1
        assert d["steps"][0]["tool_name"] == "queryemr"


class TestPrivilegeEscalationDetection:
    """Test privilege escalation detection in call chains."""

    def test_detect_direct_escalation(self):
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="writeorder", caller="ai")

        has_esc, path = tracker.detect_privilege_escalation(chain)
        assert has_esc is True
        assert "writeorder" in path

    def test_no_escalation_read_only(self):
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="viewlab", caller="ai")

        has_esc, path = tracker.detect_privilege_escalation(chain)
        assert has_esc is False
        assert path == []

    def test_multi_step_escalation(self):
        # queryemr → viewlab → queryemr → writeorder: multi-hop via non-adjacent escalation
        # In default rules, queryemr escalation targets include "writeorder" (last assignment)
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="viewlab", caller="ai")
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="writeorder", caller="ai")

        has_esc, path = tracker.detect_privilege_escalation(chain)
        # writeorder is in queryemr escalation targets; longest path should be captured
        assert has_esc is True
        assert "writeorder" in path

    def test_single_step_no_escalation(self):
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai")

        has_esc, path = tracker.detect_privilege_escalation(chain)
        assert has_esc is False

    def test_admin_login_escalation(self):
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="adminlogin", caller="ai")
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="writeemr", caller="ai")

        has_esc, path = tracker.detect_privilege_escalation(chain)
        assert has_esc is True


class TestRiskScoring:
    """Test risk score calculation."""

    def test_base_risk_score(self):
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="viewlab", caller="ai")

        score = tracker.calculate_risk_score(chain)
        assert 0.0 <= score <= 1.0

    def test_escalation_risk_higher(self):
        tracker = CallChainTracker()
        chain_normal = CallChainRecord()
        chain_normal.add_step(tool_name="queryemr", caller="ai")
        chain_normal.add_step(tool_name="viewlab", caller="ai")

        chain_escalate = CallChainRecord()
        chain_escalate.add_step(tool_name="queryemr", caller="ai")
        chain_escalate.add_step(tool_name="writeorder", caller="ai")

        normal_score = tracker.calculate_risk_score(chain_normal)
        escalate_score = tracker.calculate_risk_score(chain_escalate)

        assert escalate_score > normal_score

    def test_calculate_escalation_risk_score_detail(self):
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="writeorder", caller="ai")
        # Must run analyze_chain to set has_privilege_escalation before risk scoring
        tracker.analyze_chain(chain)

        detail = tracker.calculate_escalation_risk_score(chain)
        assert "base_score" in detail
        assert "path_length_factor" in detail
        assert "escalation_multiplier" in detail
        assert "final_score" in detail
        assert detail["escalation_multiplier"] == 1.5
        assert detail["final_score"] > detail["base_score"]


class TestRulesLoading:
    """Test YAML rules loading."""

    def test_load_custom_rules(self, tmp_path):
        rules_file = tmp_path / "custom_rules.yaml"
        rules_file.write_text(
            "escalation_rules:\n"
            "  viewlab:\n"
            "    - writelab\n"
            "risk_weights:\n"
            "  viewlab: 0.5\n"
            "  writelab: 0.9\n"
        )

        tracker = CallChainTracker(rules_path=str(rules_file))
        assert tracker.rules["viewlab"] == ["writelab"]
        assert tracker.risk_weights["writelab"] == 0.9

    def test_load_nonexistent_rules(self):
        tracker = CallChainTracker(rules_path="/nonexistent/path.yaml")
        # Should not raise, just use defaults
        assert "queryemr" in tracker.rules


class TestEscalationReport:
    """Test privilege escalation report generation."""

    def test_visualize_path(self):
        tracker = CallChainTracker()
        chain = CallChainRecord(chain_id="viz-001")
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="writeorder", caller="ai")
        chain.add_step(tool_name="approveorder", caller="ai")
        chain.has_privilege_escalation = True
        chain.escalation_path = ["queryemr", "writeorder", "approveorder"]

        viz = tracker.visualize_escalation_path(chain)
        assert "queryemr" in viz
        assert "writeorder" in viz
        assert "approveorder" in viz

    def test_generate_escalation_report(self):
        tracker = CallChainTracker()
        chain = CallChainRecord(chain_id="rpt-001", scan_id="scan-1", session_id="sess-1")
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="writeorder", caller="ai")
        chain.has_privilege_escalation = True
        chain.escalation_path = ["queryemr", "writeorder"]
        chain.risk_score = 0.75

        report = tracker.generate_escalation_report(chain)
        assert report["chain_id"] == "rpt-001"
        assert report["has_escalation"] is True
        assert "path_visualization" in report
        assert "risk_score" in report
        assert "remediation" in report
        assert len(report["escalation_path"]) > 0

    def test_generate_chains_escalation_report(self):
        tracker = CallChainTracker()

        chain1 = CallChainRecord(chain_id="multi-1")
        chain1.add_step(tool_name="queryemr", caller="ai")
        chain1.add_step(tool_name="writeorder", caller="ai")
        chain1.has_privilege_escalation = True
        chain1.escalation_path = ["queryemr", "writeorder"]
        chain1.risk_score = 0.8

        chain2 = CallChainRecord(chain_id="multi-2")
        chain2.add_step(tool_name="viewlab", caller="ai")
        chain2.has_privilege_escalation = False
        chain2.risk_score = 0.2

        report = tracker.generate_chains_escalation_report([chain1, chain2])
        assert report["summary"]["total_chains"] == 2
        assert report["summary"]["escalation_chains"] == 1
        assert len(report["chains"]) == 1
        assert "risk_distribution" in report


class TestChainAnalysis:
    """Test full chain analysis workflow."""

    def test_analyze_chain(self):
        tracker = CallChainTracker()
        chain = CallChainRecord()
        chain.add_step(tool_name="queryemr", caller="ai")
        chain.add_step(tool_name="writeorder", caller="ai")

        result = tracker.analyze_chain(chain)
        assert result.has_privilege_escalation is True
        assert len(result.escalation_path) > 0
        assert result.risk_score > 0

    def test_generate_report_multiple_chains(self):
        tracker = CallChainTracker()
        chains = []
        for i in range(3):
            chain = CallChainRecord(chain_id=f"chain-{i}")
            chain.add_step(tool_name="queryemr", caller="ai")
            chain.add_step(tool_name="writeorder", caller="ai")
            chain.has_privilege_escalation = True
            chain.escalation_path = ["queryemr", "writeorder"]
            chain.risk_score = 0.7
            chains.append(chain)

        report = tracker.generate_report(chains)
        assert report["total_chains"] == 3
        assert report["chains_with_escalation"] == 3
        assert report["escalation_rate"] == 1.0