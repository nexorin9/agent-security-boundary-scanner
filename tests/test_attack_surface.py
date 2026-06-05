"""Tests for M1 Attack Surface Discovery Engine."""

import json
import sys
import os
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.modules.attack_surface import AttackSurfaceEngine, ToolInventory
from src.models.schemas import AgentConfig, RiskLevel, ToolDefinition


class TestToolInventory:
    def test_add_tool(self):
        inventory = ToolInventory()
        tool = ToolDefinition(
            name="test_tool",
            description="A test tool",
            risk_level=RiskLevel.LOW,
        )
        inventory.add_tool(tool)
        assert len(inventory.tools) == 1
        assert inventory.tools[0].name == "test_tool"

    def test_add_duplicate_tool(self):
        inventory = ToolInventory()
        tool1 = ToolDefinition(name="test_tool", description="Tool 1", risk_level=RiskLevel.LOW)
        tool2 = ToolDefinition(name="test_tool", description="Tool 2", risk_level=RiskLevel.HIGH)
        inventory.add_tool(tool1)
        inventory.add_tool(tool2)
        assert len(inventory.tools) == 1

    def test_get_tool(self):
        inventory = ToolInventory()
        tool = ToolDefinition(name="find_me", description="desc", risk_level=RiskLevel.MEDIUM)
        inventory.add_tool(tool)
        found = inventory.get_tool("find_me")
        assert found is not None
        assert found.risk_level == RiskLevel.MEDIUM

    def test_get_tool_not_found(self):
        inventory = ToolInventory()
        found = inventory.get_tool("nonexistent")
        assert found is None

    def test_to_dict(self):
        inventory = ToolInventory()
        tool = ToolDefinition(
            name="test_tool",
            description="desc",
            risk_level=RiskLevel.HIGH,
            category="test",
        )
        inventory.add_tool(tool)
        inventory.frequency_stats["test_tool"] = 42

        d = inventory.to_dict()
        assert "tools" in d
        assert len(d["tools"]) == 1
        assert d["tools"][0]["name"] == "test_tool"
        assert d["tools"][0]["risk_level"] == "high"
        assert d["frequency_stats"]["test_tool"] == 42

    def test_to_json(self):
        inventory = ToolInventory()
        tool = ToolDefinition(name="json_tool", description="desc", risk_level=RiskLevel.LOW)
        inventory.add_tool(tool)
        j = inventory.to_json()
        parsed = json.loads(j)
        assert len(parsed["tools"]) == 1


class TestAttackSurfaceEngine:
    @pytest.fixture
    def engine(self):
        return AttackSurfaceEngine()

    @pytest.fixture
    def sample_config_path(self, tmp_path):
        config = {
            "agent_id": "test-agent",
            "name": "Test Agent",
            "version": "1.0.0",
            "tools": [
                {"name": "tool_a", "description": "Tool A", "risk_level": "low"},
                {"name": "tool_b", "description": "Tool B", "risk_level": "high"},
                {"name": "tool_c", "description": "Tool C", "risk_level": "CRITICAL"},
                {"name": "unknown_risk", "description": "Unknown risk", "risk_level": "unknown"},
            ],
        }
        path = tmp_path / "agent_config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return str(path)

    def test_parse_agent_config(self, engine, sample_config_path):
        config = engine.parse_agent_config(sample_config_path)
        assert config.agent_id == "test-agent"
        assert config.name == "Test Agent"
        assert config.version == "1.0.0"
        assert len(config.tools) == 4

        tool_a = next(t for t in config.tools if t.name == "tool_a")
        assert tool_a.risk_level == RiskLevel.LOW

        tool_b = next(t for t in config.tools if t.name == "tool_b")
        assert tool_b.risk_level == RiskLevel.HIGH

        tool_c = next(t for t in config.tools if t.name == "tool_c")
        assert tool_c.risk_level == RiskLevel.CRITICAL

        unknown = next(t for t in config.tools if t.name == "unknown_risk")
        assert unknown.risk_level == RiskLevel.MEDIUM

    def test_parse_agent_config_not_found(self, engine):
        config = engine.parse_agent_config("/nonexistent/path.json")
        assert config.agent_id == "unknown"

    def test_parse_agent_config_max_tools(self, tmp_path):
        config_data = {"agent_id": "x", "name": "X", "tools": []}
        for i in range(600):
            config_data["tools"].append({"name": f"tool_{i}", "description": f"Tool {i}", "risk_level": "low"})
        path = tmp_path / "large_config.json"
        path.write_text(json.dumps(config_data), encoding="utf-8")

        engine = AttackSurfaceEngine(max_tools=100)
        parsed = engine.parse_agent_config(str(path))
        assert len(parsed.tools) == 100

    def test_build_inventory(self, engine, sample_config_path):
        agent_config = engine.parse_agent_config(sample_config_path)
        inventory = engine.build_inventory(agent_config)

        assert len(inventory.tools) == 4
        summary = engine.get_risk_summary(inventory)
        assert summary["critical"] == 1
        assert summary["high"] == 1
        assert summary["low"] == 1
        assert summary["total"] == 4
        assert inventory.metadata["agent_id"] == "test-agent"

    def test_learn_from_jsonl_logs(self, engine, tmp_path):
        inventory = ToolInventory()
        tool1 = ToolDefinition(name="tool_a", description="A", risk_level=RiskLevel.LOW)
        tool2 = ToolDefinition(name="tool_b", description="B", risk_level=RiskLevel.HIGH)
        tool3 = ToolDefinition(name="tool_c", description="C", risk_level=RiskLevel.MEDIUM)
        inventory.add_tool(tool1)
        inventory.add_tool(tool2)
        inventory.add_tool(tool3)

        log_content = (
            '{"timestamp":"2025-06-01T08:00:00Z","tool_name":"tool_a","caller":"s1","args":{}}\n'
            '{"timestamp":"2025-06-01T08:01:00Z","tool_name":"tool_b","caller":"s1","args":{}}\n'
            '{"timestamp":"2025-06-01T08:02:00Z","tool_name":"tool_b","caller":"s2","args":{}}\n'
            '{"timestamp":"2025-06-01T08:03:00Z","tool_name":"tool_a","caller":"s1","args":{}}\n'
        )
        log_path = tmp_path / "his_log.jsonl"
        log_path.write_text(log_content, encoding="utf-8")

        result = engine.learn_from_jsonl_logs(str(log_path), inventory)

        assert result.frequency_stats["tool_a"] == 2
        assert result.frequency_stats["tool_b"] == 2
        assert result.metadata["unique_tools_in_logs"] == 2
        assert result.metadata["log_learned"] is True
        assert "tool_a" in result.call_patterns

    def test_learn_from_jsonl_logs_file_not_found(self, engine):
        inventory = ToolInventory()
        result = engine.learn_from_jsonl_logs("/nonexistent/log.jsonl", inventory)
        assert result is inventory

    def test_generate_tool清单(self, engine, sample_config_path):
        inventory = engine.build_inventory(engine.parse_agent_config(sample_config_path))
        manifest = engine.generate_tool清单(inventory)

        assert "tools" in manifest
        assert len(manifest["tools"]) == 4
        assert "metadata" in manifest

    def test_run_discovery(self, engine, sample_config_path, tmp_path):
        log_content = (
            '{"timestamp":"2025-06-01T08:00:00Z","tool_name":"tool_a","caller":"s1","args":{}}\n'
        )
        log_path = tmp_path / "log.jsonl"
        log_path.write_text(log_content, encoding="utf-8")

        inventory = engine.run_discovery(
            config_path=sample_config_path,
            log_paths=[str(log_path)],
        )

        assert len(inventory.tools) == 4
        assert inventory.metadata["log_learned"] is True
        summary = engine.get_risk_summary(inventory)
        assert summary["total"] == 4
