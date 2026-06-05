"""M1: Attack Surface Discovery Engine - parses AI agent configs and learns from HIS logs."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from src.models.schemas import AgentConfig, RiskLevel, ToolDefinition


class ToolInventory:
    """Represents a structured tool inventory with risk annotations."""

    def __init__(self):
        self.tools: list[ToolDefinition] = []
        self.call_patterns: dict[str, Any] = {}
        self.frequency_stats: dict[str, int] = {}
        self.chain_stats: dict[str, dict[str, int]] = {}
        self.metadata: dict[str, Any] = {}

    def add_tool(self, tool: ToolDefinition) -> None:
        """Add a tool to the inventory."""
        if not any(t.name == tool.name for t in self.tools):
            self.tools.append(tool)

    def get_tool(self, name: str) -> Optional[ToolDefinition]:
        """Get a tool by name."""
        for tool in self.tools:
            if tool.name == name:
                return tool
        return None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "tools": [
                {
                    "name": t.name,
                    "description": t.description,
                    "risk_level": t.risk_level.value,
                    "category": t.category,
                    "parameters": t.parameters,
                    "metadata": t.metadata,
                }
                for t in self.tools
            ],
            "call_patterns": self.call_patterns,
            "frequency_stats": self.frequency_stats,
            "chain_stats": self.chain_stats,
            "metadata": self.metadata,
        }

    def to_json(self) -> str:
        """Serialize to JSON string."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2, default=str)


class AttackSurfaceEngine:
    """Discovers attack surface from AI agent configurations and HIS logs."""

    def __init__(self, config_path: str | None = None, max_tools: int = 500):
        self.config_path = config_path
        self.max_tools = max_tools
        self._inventory: Optional[ToolInventory] = None

    def parse_agent_config(self, config_path: str | Path | None = None) -> AgentConfig:
        """Parse agent_config.json to extract tool list."""
        path = Path(config_path or self.config_path or "data/sample_configs/ai_config_sample.json")
        if not path.exists():
            return AgentConfig(agent_id="unknown", name="Unknown Agent")

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        agent_id = data.get("agent_id", "unknown")
        name = data.get("name", "Unknown Agent")
        version = data.get("version")
        tools_data = data.get("tools", [])
        session_isolation = data.get("session_isolation")
        system_prompt = data.get("system_prompt")
        metadata = data.get("metadata")

        tools = []
        for tool_data in tools_data[: self.max_tools]:
            risk_level_str = tool_data.get("risk_level", "medium")
            try:
                risk_level = RiskLevel(risk_level_str.lower())
            except ValueError:
                risk_level = RiskLevel.MEDIUM

            tool = ToolDefinition(
                name=tool_data.get("name", "unknown"),
                description=tool_data.get("description", ""),
                risk_level=risk_level,
                category=tool_data.get("category"),
                parameters=tool_data.get("parameters"),
                metadata=tool_data.get("metadata"),
            )
            tools.append(tool)

        return AgentConfig(
            agent_id=agent_id,
            name=name,
            version=version,
            tools=tools,
            session_isolation=session_isolation,
            system_prompt=system_prompt,
            metadata=metadata,
        )

    def build_inventory(self, agent_config: AgentConfig | None = None) -> ToolInventory:
        """Build tool inventory from agent config."""
        if agent_config is None:
            agent_config = self.parse_agent_config()

        inventory = ToolInventory()
        inventory.metadata = {
            "agent_id": agent_config.agent_id,
            "agent_name": agent_config.name,
            "version": agent_config.version,
            "tool_count": len(agent_config.tools),
            "generated_at": datetime.utcnow().isoformat(),
        }

        for tool in agent_config.tools:
            inventory.add_tool(tool)

        inventory.metadata["high_risk_count"] = sum(
            1 for t in inventory.tools if t.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        )
        inventory.metadata["medium_risk_count"] = sum(
            1 for t in inventory.tools if t.risk_level == RiskLevel.MEDIUM
        )
        inventory.metadata["low_risk_count"] = sum(
            1 for t in inventory.tools if t.risk_level == RiskLevel.LOW
        )

        self._inventory = inventory
        return inventory

    def learn_from_jsonl_logs(
        self,
        log_path: str | Path,
        inventory: ToolInventory | None = None,
    ) -> ToolInventory:
        """Learn tool call patterns from HIS JSONL logs.

        Log format per line: {"timestamp": "...", "tool_name": "...", "caller": "...", "args": {...}}
        """
        if inventory is None:
            inventory = self._inventory or self.build_inventory()

        path = Path(log_path)
        if not path.exists():
            return inventory

        frequency: dict[str, int] = {}
        chain_next: dict[str, dict[str, int]] = {}
        last_tool: dict[str, str] = {}

        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                timestamp_str = entry.get("timestamp", "")
                tool_name = entry.get("tool_name", "")
                caller = entry.get("caller", "unknown")
                args = entry.get("args", {})

                if timestamp_str:
                    try:
                        dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
                        hour = dt.hour
                    except (ValueError, TypeError):
                        hour = -1
                else:
                    hour = -1

                frequency[tool_name] = frequency.get(tool_name, 0) + 1

                session_key = caller
                if session_key in last_tool:
                    prev_tool = last_tool[session_key]
                    if prev_tool not in chain_next:
                        chain_next[prev_tool] = {}
                    chain_next[prev_tool][tool_name] = chain_next[prev_tool].get(tool_name, 0) + 1

                last_tool[session_key] = tool_name

                if tool_name not in inventory.call_patterns:
                    inventory.call_patterns[tool_name] = {
                        "total_calls": 0,
                        "callers": set(),
                        "hour_distribution": {},
                        "sample_args": [],
                    }

                pattern = inventory.call_patterns[tool_name]
                pattern["total_calls"] = frequency[tool_name]
                pattern["callers"].add(caller)
                if hour >= 0:
                    pattern["hour_distribution"][hour] = pattern["hour_distribution"].get(hour, 0) + 1

                if len(pattern["sample_args"]) < 3:
                    pattern["sample_args"].append(args)

        inventory.call_patterns = {
            name: {
                "total_calls": int(data["total_calls"]),
                "callers": list(data["callers"]),
                "hour_distribution": {int(k): int(v) for k, v in data["hour_distribution"].items()},
                "sample_args": data["sample_args"],
            }
            for name, data in inventory.call_patterns.items()
        }

        inventory.frequency_stats = {name: int(count) for name, count in frequency.items()}
        inventory.chain_stats = {
            prev: {next_tool: int(count) for next_tool, count in nexts.items()}
            for prev, nexts in chain_next.items()
        }

        for tool in inventory.tools:
            if tool.name in frequency:
                tool.metadata = tool.metadata or {}
                tool.metadata["call_frequency"] = frequency[tool.name]
                tool.metadata["is_high_frequency"] = frequency[tool.name] > 100

        inventory.metadata["log_learned"] = True
        inventory.metadata["unique_tools_in_logs"] = len(frequency)

        return inventory

    def generate_tool清单(self, inventory: ToolInventory | None = None) -> dict[str, Any]:
        """Generate structured tool manifest (JSON) for consumption by other modules."""
        if inventory is None:
            inventory = self._inventory or self.build_inventory()

        return inventory.to_dict()

    def get_risk_summary(self, inventory: ToolInventory | None = None) -> dict[str, int]:
        """Get risk level summary."""
        if inventory is None:
            inventory = self._inventory or self.build_inventory()

        return {
            "critical": sum(1 for t in inventory.tools if t.risk_level == RiskLevel.CRITICAL),
            "high": sum(1 for t in inventory.tools if t.risk_level == RiskLevel.HIGH),
            "medium": sum(1 for t in inventory.tools if t.risk_level == RiskLevel.MEDIUM),
            "low": sum(1 for t in inventory.tools if t.risk_level == RiskLevel.LOW),
            "total": len(inventory.tools),
        }

    def run_discovery(
        self,
        config_path: str | None = None,
        log_paths: list[str] | None = None,
    ) -> ToolInventory:
        """Run full attack surface discovery: config parsing + log learning."""
        agent_config = self.parse_agent_config(config_path)
        inventory = self.build_inventory(agent_config)

        if log_paths:
            for log_path in log_paths:
                inventory = self.learn_from_jsonl_logs(log_path, inventory)

        return inventory
