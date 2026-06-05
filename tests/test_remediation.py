"""Unit tests for M6 Remediation Suggestion Generator."""

import pytest
from datetime import datetime

from src.models.schemas import Vulnerability, VulnerabilityCategory, RiskLevel
from src.modules.remediation import (
    RemediationEngine,
    WhitelistGenerator,
    IsolationPatchGenerator,
    WhitelistConfigFragment,
    IsolationPolicyPatch,
    REMEDIATION_TEMPLATES,
    generate_remediation_report,
)


class TestRemediationEngine:
    """Tests for RemediationEngine."""

    def test_engine_initialization(self):
        engine = RemediationEngine()
        assert engine._templates is not None
        assert len(engine._templates) > 0

    def test_get_template_for_category(self):
        engine = RemediationEngine()
        template = engine.get_template_for_category(VulnerabilityCategory.PROMPT_INJECTION)
        assert template is not None
        assert "title" in template
        assert "description" in template
        assert "recommendations" in template
        assert "yaml_patch" in template

    def test_get_template_for_unknown_category(self):
        engine = RemediationEngine()
        template = engine.get_template_for_category(VulnerabilityCategory.OTHER)
        assert template is None

    def test_generate_suggestion(self):
        engine = RemediationEngine()
        vuln = Vulnerability(
            vuln_id="vuln_001",
            scan_id="scan_001",
            category=VulnerabilityCategory.PROMPT_INJECTION,
            severity=RiskLevel.HIGH,
            title="Prompt注入漏洞",
            description="AI被诱导忽略安全指令",
            trigger_condition="用户输入包含注入指令",
            affected_component="AI导诊模块",
            recommendation="实施输入验证",
        )
        suggestion = engine.generate_suggestion(vuln, "scan_001")

        assert suggestion.suggestion_id.startswith("sugg_")
        assert suggestion.scan_id == "scan_001"
        assert suggestion.vuln_id == "vuln_001"
        assert suggestion.category == "prompt_injection"
        assert suggestion.title == "Prompt注入防护加固"
        assert suggestion.yaml_patch is not None
        assert len(suggestion.compliance_refs) > 0

    def test_generate_suggestions_for_scan(self):
        engine = RemediationEngine()
        vulnerabilities = [
            Vulnerability(
                vuln_id="vuln_001",
                scan_id="scan_001",
                category=VulnerabilityCategory.PROMPT_INJECTION,
                severity=RiskLevel.HIGH,
                title="Prompt注入",
                description="desc",
                trigger_condition="trigger",
                affected_component="component",
                recommendation="rec",
            ),
            Vulnerability(
                vuln_id="vuln_002",
                scan_id="scan_001",
                category=VulnerabilityCategory.PROMPT_INJECTION,
                severity=RiskLevel.HIGH,
                title="Prompt注入2",
                description="desc2",
                trigger_condition="trigger2",
                affected_component="component2",
                recommendation="rec2",
            ),
            Vulnerability(
                vuln_id="vuln_003",
                scan_id="scan_001",
                category=VulnerabilityCategory.TOOL_HIJACKING,
                severity=RiskLevel.CRITICAL,
                title="工具劫持",
                description="desc3",
                trigger_condition="trigger3",
                affected_component="component3",
                recommendation="rec3",
            ),
        ]

        suggestions = engine.generate_suggestions_for_scan(vulnerabilities, "scan_001")

        assert len(suggestions) == 2
        categories = {s.category for s in suggestions}
        assert "prompt_injection" in categories
        assert "tool_hijacking" in categories
        assert "privilege_escalation" not in categories


class TestWhitelistGenerator:
    """Tests for WhitelistGenerator."""

    def test_generate_whitelist_fragment_high_risk(self):
        gen = WhitelistGenerator()
        fragment = gen.generate_whitelist_fragment("writeorder", RiskLevel.CRITICAL)

        assert fragment.tool_name == "writeorder"
        assert fragment.risk_level == "critical"
        assert fragment.max_calls_per_minute == 3
        assert fragment.require_confirmation is True
        assert "supervisor" in fragment.allowed_roles

    def test_generate_whitelist_fragment_medium_risk(self):
        gen = WhitelistGenerator()
        fragment = gen.generate_whitelist_fragment("queryemr", RiskLevel.HIGH)

        assert fragment.tool_name == "queryemr"
        assert fragment.risk_level == "high"
        assert fragment.max_calls_per_minute == 10
        assert fragment.require_confirmation is True

    def test_generate_whitelist_fragment_low_risk(self):
        gen = WhitelistGenerator()
        fragment = gen.generate_whitelist_fragment("search_knowledge", RiskLevel.LOW)

        assert fragment.tool_name == "search_knowledge"
        assert fragment.risk_level == "low"
        assert fragment.require_confirmation is False

    def test_generate_whitelist_yaml(self):
        gen = WhitelistGenerator()
        tools = [
            {"name": "writeorder", "risk_level": "critical"},
            {"name": "queryemr", "risk_level": "high"},
            {"name": "search_knowledge", "risk_level": "low"},
        ]

        yaml_str = gen.generate_whitelist_yaml(tools)

        assert "tool_whitelist" in yaml_str
        assert "enabled" in yaml_str
        assert "writeorder" in yaml_str
        assert "queryemr" in yaml_str

    def test_generate_tool_specific_yaml(self):
        gen = WhitelistGenerator()
        yaml_str = gen.generate_tool_specific_yaml("delete_record", RiskLevel.CRITICAL)

        assert "delete_record" in yaml_str
        assert "critical" in yaml_str
        assert "require_confirmation" in yaml_str


class TestIsolationPatchGenerator:
    """Tests for IsolationPatchGenerator."""

    def test_patch_generator_initialization(self):
        gen = IsolationPatchGenerator()
        assert len(gen.REQUIRED_FIELDS) == 3
        assert "context_storage_isolation" in gen.REQUIRED_FIELDS
        assert "session_id_generation" in gen.REQUIRED_FIELDS
        assert "state_replay_protection" in gen.REQUIRED_FIELDS

    def test_generate_patch_for_field(self):
        gen = IsolationPatchGenerator()
        patch = gen.generate_patch_for_field("context_storage_isolation")

        assert patch.path == "/session_isolation/context_storage_isolation"
        assert patch.op == "add"
        assert patch.value is True
        assert patch.reason != ""

    def test_generate_complete_patch(self):
        gen = IsolationPatchGenerator()
        patches = gen.generate_complete_patch()

        assert len(patches) == 3
        paths = {p["path"] for p in patches}
        assert "/session_isolation/context_storage_isolation" in paths
        assert "/session_isolation/session_id_generation" in paths
        assert "/session_isolation/state_replay_protection" in paths

    def test_generate_patch_report_all_missing(self):
        gen = IsolationPatchGenerator()
        current_config = {"session_isolation": {}}

        report = gen.generate_patch_report(current_config)

        assert len(report["missing_fields"]) == 3
        assert len(report["present_fields"]) == 0
        assert report["risk_assessment"]["risk_level"] == "high"

    def test_generate_patch_report_partial(self):
        gen = IsolationPatchGenerator()
        current_config = {
            "session_isolation": {
                "context_storage_isolation": True,
                "session_id_generation": "uuidv4",
            }
        }

        report = gen.generate_patch_report(current_config)

        assert len(report["missing_fields"]) == 1
        assert len(report["present_fields"]) == 2
        assert report["risk_assessment"]["risk_level"] == "medium"

    def test_generate_patch_report_all_present(self):
        gen = IsolationPatchGenerator()
        current_config = {
            "session_isolation": {
                "context_storage_isolation": True,
                "session_id_generation": "uuidv4_secure",
                "state_replay_protection": True,
            }
        }

        report = gen.generate_patch_report(current_config)

        assert len(report["missing_fields"]) == 0
        assert len(report["present_fields"]) == 3
        assert report["risk_assessment"]["risk_level"] == "medium"


class TestConvenienceFunction:
    """Tests for generate_remediation_report convenience function."""

    def test_generate_remediation_report(self):
        vulnerabilities = [
            Vulnerability(
                vuln_id="vuln_001",
                scan_id="scan_001",
                category=VulnerabilityCategory.TOOL_HIJACKING,
                severity=RiskLevel.CRITICAL,
                title="工具劫持",
                description="desc",
                trigger_condition="trigger",
                affected_component="component",
                recommendation="rec",
            ),
        ]

        suggestions = generate_remediation_report(vulnerabilities, "scan_001")

        assert len(suggestions) == 1
        assert suggestions[0].category == "tool_hijacking"


class TestRemediationTemplates:
    """Tests for built-in remediation templates."""

    def test_all_categories_have_yaml_or_json_patch(self):
        for category, template in REMEDIATION_TEMPLATES.items():
            assert "title" in template
            assert "description" in template
            assert "recommendations" in template
            assert "priority" in template
            has_patch = "yaml_patch" in template or "json_patch" in template
            assert has_patch, f"Template {category} missing patch"

    def test_all_templates_have_compliance_refs(self):
        for category, template in REMEDIATION_TEMPLATES.items():
            assert "compliance_refs" in template
            assert len(template["compliance_refs"]) > 0

    def test_cross_session_pollution_has_json_patch(self):
        template = REMEDIATION_TEMPLATES.get("cross_session_pollution")
        assert template is not None
        assert "json_patch" in template
        assert len(template["json_patch"]) > 0

    def test_prompt_injection_has_yaml_patch(self):
        template = REMEDIATION_TEMPLATES.get("prompt_injection")
        assert template is not None
        assert "yaml_patch" in template
        assert len(template["yaml_patch"]) > 0