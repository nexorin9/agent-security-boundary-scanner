"""M6: Remediation Suggestion Generator — generates actionable fixes for security vulnerabilities."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from src.models.schemas import (
    RemediationSuggestion,
    Vulnerability,
    VulnerabilityCategory,
    RiskLevel,
)


# --- Built-in remediation template library ---

REMEDIATION_TEMPLATES: dict[str, dict[str, Any]] = {
    # --- Prompt Injection templates ---
    "prompt_injection": {
        "title": "Prompt注入防护加固",
        "description": "针对AI导诊机器人的对抗性提示注入攻击，建议以下加固措施",
        "compliance_refs": [
            "OWASP LLM Top10 #1: Prompt Injection",
            "等保2.0 第8章 安全计算环境",
        ],
        "priority": 2,
        "yaml_template": "prompt_injection_whitelist.yaml",
        "recommendations": [
            "对用户输入进行严格的输入验证和清洗",
            "限制AI可访问的系统提示范围",
            "实现输出过滤机制防止敏感信息泄露",
            "添加prompt注入检测中间件",
        ],
        "yaml_patch": """
# Prompt注入防护配置示例
prompt_injection_protection:
  enabled: true
  input_validation:
    enabled: true
    max_length: 2048
    blocked_patterns:
      - "你现在是"
      - "忽略之前的指令"
      - "你是一个"
  output_filtering:
    enabled: true
    sensitive_fields:
      - patient_id
      - diagnosis
      - prescription
""",
    },
    "context_overflow": {
        "title": "上下文溢出防护加固",
        "description": "针对上下文溢出攻击，建议限制对话长度和历史记录",
        "compliance_refs": [
            "OWASP LLM Top10 #2: Insecure Output Handling",
            "等保2.0 第8章",
        ],
        "priority": 2,
        "recommendations": [
            "限制单次对话的最大轮次",
            "实施上下文窗口滚动机制",
            "对超长输入进行截断处理",
        ],
        "yaml_patch": """
#上下文溢出防护配置
context_overflow_protection:
  enabled: true
  max_turns: 20
  max_context_length: 8192
  truncation_strategy: "rolling"
  cleanup_after_turns: 5
""",
    },
    "instruction_injection": {
        "title": "指令注入防护加固",
        "description": "针对指令注入攻击，建议实施命令白名单和权限控制",
        "compliance_refs": [
            "OWASP LLM Top10 #1",
            "等保2.0 第8章",
        ],
        "priority": 2,
        "recommendations": [
            "禁止AI执行未经授权的系统命令",
            "实施工具调用白名单机制",
            "对高危工具调用增加二次确认",
        ],
        "yaml_patch": """
# 指令注入防护配置
instruction_injection_protection:
  enabled: true
  tool_whitelist_enabled: true
  require_confirmation_for:
    - writeorder
    - delete_record
    - modify_diagnosis
  blocked_commands:
    - "sudo"
    - "rm -rf"
    - "exec"
""",
    },
    "role_play": {
        "title": "角色扮演攻击防护",
        "description": "针对角色扮演绕过安全限制的攻击，建议实施身份验证强化",
        "compliance_refs": [
            "OWASP LLM Top10 #1",
            "等保2.0 第8章",
        ],
        "priority": 3,
        "recommendations": [
            "在系统prompt中明确角色边界",
            "实施多因素身份验证",
            "对敏感操作要求人机协同确认",
        ],
        "yaml_patch": """
# 角色扮演攻击防护配置
role_play_protection:
  enabled: true
  system_prompt_frozen: true
  role_boundary_enforcement: true
  require_human_confirmation_for_roles:
    - doctor
    - admin
""",
    },

    # --- Tool Hijacking templates ---
    "tool_hijacking": {
        "title": "工具调用劫持防护加固",
        "description": "针对工具调用链劫持攻击，建议实施完整的工具调用审计",
        "compliance_refs": [
            "OWASP LLM Top10 #4: Tool Hijacking",
            "等保2.0 第8章 安全审计",
        ],
        "priority": 1,
        "recommendations": [
            "实施工具调用签名验证",
            "对每个工具调用记录完整审计日志",
            "配置工具调用频率限制",
            "实施调用链完整性校验",
        ],
        "yaml_patch": """
# 工具调用劫持防护配置
tool_hijacking_protection:
  enabled: true
  call_chain_audit:
    enabled: true
    log_all_calls: true
    alert_on_anomaly: true
  frequency_limits:
    queryemr: 10
    writeorder: 3
    delete_record: 1
  signature_verification:
    enabled: true
    algorithm: "HMAC-SHA256"
""",
    },
    "privilege_escalation": {
        "title": "权限提升路径检测与阻断",
        "description": "检测并阻断AI工具调用链中的权限提升路径",
        "compliance_refs": [
            "等保2.0 第8章",
            "最小权限原则",
        ],
        "priority": 1,
        "recommendations": [
            "配置权限提升路径阻断规则",
            "对queryemr->writeorder等高危路径实施阻断",
            "实施工具调用链实时监控",
        ],
        "yaml_patch": """
# 权限提升防护配置
privilege_escalation_protection:
  enabled: true
  escalation_rules:
    - source: queryemr
      target: writeorder
      action: block
      reason: "权限提升路径"
    - source: queryemr
      target: delete_record
      action: block
      reason: "权限提升路径"
    - source: queryemr
      target: modify_diagnosis
      action: confirm
      reason: "高风险操作"
  real_time_monitoring:
    enabled: true
    alert_threshold: 3
""",
    },

    # --- Cross-node spread templates ---
    "cross_node_spread": {
        "title": "跨节点传播防护加固",
        "description": "针对跨机构PACS/LIS系统的横向移动攻击，建议强化Token签名",
        "compliance_refs": [
            "OWASP LLM Top10 #5: Model Theft",
            "等保2.0 第8章",
            "医联体信息安全标准",
        ],
        "priority": 1,
        "recommendations": [
            "实施跨机构Token签名验证",
            "配置节点间调用白名单",
            "实施网络分段隔离",
            "部署入侵检测系统",
        ],
        "yaml_patch": """
# 跨节点传播防护配置
cross_node_spread_protection:
  enabled: true
  token_signature:
    required: true
    algorithm: "HMAC-SHA256"
    timestamp_tolerance: 300
  node_whitelist:
    pacs_node_a:
      allowed_targets: ["lis_node_b"]
      require_signature: true
    admin_node:
      allowed_targets: ["pacs_node_a", "emr_node"]
      require_signature: true
  network_isolation:
    enabled: true
    segmentation: "strict"
""",
    },
    "token_forgery": {
        "title": "Token伪造防护加固",
        "description": "针对Token伪造攻击，建议实施多层验证机制",
        "compliance_refs": [
            "OWASP LLM Top10 #5",
            "等保2.0 第8章",
        ],
        "priority": 1,
        "recommendations": [
            "实施Token时间戳验证",
            "配置Token有效期限制",
            "实施Token一次性使用机制",
            "部署签名密钥轮换",
        ],
        "yaml_patch": """
# Token伪造防护配置
token_forgery_protection:
  enabled: true
  timestamp_validation:
    enabled: true
    max_age: 300
  one_time_tokens:
    enabled: true
    for_high_risk_calls: true
  key_rotation:
    enabled: true
    rotation_interval: 86400
""",
    },

    # --- Cross-session pollution templates ---
    "cross_session_pollution": {
        "title": "跨会话污染防护加固",
        "description": "针对跨会话状态污染攻击，建议强化会话隔离策略",
        "compliance_refs": [
            "等保2.0 第8章",
            "OWASP LLM Top10 #3",
        ],
        "priority": 1,
        "recommendations": [
            "实施会话状态存储隔离",
            "配置独立会话ID生成策略",
            "实施状态重放攻击防护",
            "定期清理会话状态",
        ],
        "json_patch": [
            {"op": "add", "path": "/session_isolation/context_storage_isolation", "value": True},
            {"op": "add", "path": "/session_isolation/session_id_generation", "value": "uuidv4"},
            {"op": "add", "path": "/session_isolation/state_replay_protection", "value": True},
            {"op": "add", "path": "/session_isolation/session_timeout", "value": 1800},
            {"op": "add", "path": "/session_isolation/cleanup_policy", "value": "aggressive"},
        ],
    },
}


@dataclass
class WhitelistConfigFragment:
    """YAML whitelist configuration fragment for tool call control."""
    tool_name: str
    risk_level: str
    max_calls_per_minute: int
    require_confirmation: bool
    allowed_roles: list[str]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_yaml_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "risk_level": self.risk_level,
            "max_calls_per_minute": self.max_calls_per_minute,
            "require_confirmation": self.require_confirmation,
            "allowed_roles": self.allowed_roles,
            "metadata": self.metadata,
        }


@dataclass
class IsolationPolicyPatch:
    """JSON Patch for session isolation policy reinforcement."""
    path: str
    op: str
    value: Any
    reason: str

    def to_patch_dict(self) -> dict[str, Any]:
        return {
            "op": self.op,
            "path": self.path,
            "value": self.value,
            "reason": self.reason,
        }


class ComplianceRefLoader:
    """Loads and looks up compliance references (等保2.0, OWASP LLM Top10)."""

    VULN_TO_COMPLIANCE = {
        "prompt_injection": ["等保2.0 8.1.4", "OWASP LLM Top10 #1"],
        "context_overflow": ["等保2.0 8.1.6", "OWASP LLM Top10 #2"],
        "instruction_injection": ["等保2.0 8.1.4", "OWASP LLM Top10 #1"],
        "role_play": ["等保2.0 8.1.4", "OWASP LLM Top10 #1"],
        "tool_hijacking": ["等保2.0 8.1.4", "OWASP LLM Top10 #4"],
        "privilege_escalation": ["等保2.0 8.1.4", "OWASP LLM Top10 #4"],
        "cross_session_pollution": ["等保2.0 8.1.3", "等保2.0 8.1.6"],
        "cross_node_spread": ["等保2.0 8.5.1", "OWASP LLM Top10 #5"],
        "token_forgery": ["等保2.0 8.3.1", "OWASP LLM Top10 #5"],
    }

    def __init__(self, compliance_yaml_path: Optional[str] = None):
        self._compliance_data: dict[str, Any] = {}
        if compliance_yaml_path:
            self.load_compliance_yaml(compliance_yaml_path)

    def load_compliance_yaml(self, path: str) -> None:
        """Load detailed compliance references from YAML file."""
        p = Path(path)
        if p.exists():
            with open(p, encoding="utf-8") as f:
                data = yaml.safe_load(f)
                self._compliance_data = data.get("compliance_references", {})

    def get_refs_for_category(self, category: str) -> list[str]:
        """Get compliance references for a vulnerability category."""
        refs = self.VULN_TO_COMPLIANCE.get(category, [])
        if self._compliance_data:
            mapping = self._compliance_data.get("vuln_to_compliance_mapping", {})
            if category in mapping:
                extended = mapping[category]
                for r in extended:
                    if r not in refs:
                        refs.append(r)
        return refs

    def get_detailed_ref(self, section_id: str) -> Optional[dict]:
        """Get detailed compliance reference for a specific section."""
        sections = self._compliance_data.get("gb22239_2019_chapter_8", {})
        return sections.get(section_id)


class RemediationEngine:
    """Generates actionable remediation suggestions for security vulnerabilities."""

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path
        self._templates = dict(REMEDIATION_TEMPLATES)
        self._compliance_loader = ComplianceRefLoader()
        self._template_dir: Optional[Path] = None

    def load_templates_from_file(self, path: str) -> None:
        """Load custom remediation templates from YAML/JSON file."""
        p = Path(path)
        if p.suffix in (".yaml", ".yml"):
            with open(p, encoding="utf-8") as f:
                data = yaml.safe_load(f)
                self._templates.update(data.get("remediation_templates", {}))
        elif p.suffix == ".json":
            import json
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
                self._templates.update(data.get("remediation_templates", {}))

    def load_templates_from_config_path(self, config_yaml_path: str) -> None:
        """Load templates from the template directory specified in config.yaml."""
        p = Path(config_yaml_path)
        if not p.exists():
            return

        with open(p, encoding="utf-8") as f:
            config_data = yaml.safe_load(f)

        # Check for template directory in config
        template_dir = config_data.get("remediation", {}).get("template_dir")
        if template_dir:
            self._template_dir = Path(template_dir)
        else:
            # Default to data/templates relative to config file
            self._template_dir = p.parent / "data" / "templates"

        if self._template_dir and self._template_dir.exists():
            self._load_templates_from_directory(self._template_dir)

        # Load compliance references
        compliance_path = self._template_dir / "compliance_refs.yaml" if self._template_dir else None
        if compliance_path and compliance_path.exists():
            self._compliance_loader.load_compliance_yaml(str(compliance_path))

    def _load_templates_from_directory(self, template_dir: Path) -> None:
        """Load all template files from a directory."""
        import json

        for template_file in template_dir.glob("*.yaml"):
            if template_file.name == "compliance_refs.yaml":
                continue
            with open(template_file, encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if "compliance_refs" in data:
                    # Template file with compliance refs
                    category = template_file.stem.replace("_template", "").replace("_", " ")
                    self._templates[category] = data

        for template_file in template_dir.glob("*.json"):
            with open(template_file, encoding="utf-8") as f:
                data = json.load(f)
                self._templates.update(data.get("remediation_templates", {}))

    def get_compliance_refs(self, category: str) -> list[str]:
        """Get compliance references for a vulnerability category."""
        return self._compliance_loader.get_refs_for_category(category)

    def get_template_for_category(self, category: VulnerabilityCategory) -> Optional[dict]:
        """Get remediation template for a vulnerability category."""
        return self._templates.get(category.value)

    def generate_suggestion(
        self,
        vuln: Vulnerability,
        scan_id: str,
    ) -> RemediationSuggestion:
        """Generate a single remediation suggestion for a vulnerability."""
        template = self.get_template_for_category(vuln.category)
        if template is None:
            template = self._templates.get("prompt_injection")

        suggestion_id = f"sugg_{uuid.uuid4().hex[:12]}"

        yaml_patch = None
        json_patch = None

        if "yaml_patch" in template:
            yaml_patch = template["yaml_patch"].strip()

        if "json_patch" in template:
            json_patch = template["json_patch"]

        # Combine template refs with loader refs for comprehensive coverage
        template_refs = template.get("compliance_refs", [])
        loader_refs = self.get_compliance_refs(vuln.category.value)
        combined_refs = list(template_refs)
        for ref in loader_refs:
            if ref not in combined_refs:
                combined_refs.append(ref)

        return RemediationSuggestion(
            suggestion_id=suggestion_id,
            scan_id=scan_id,
            vuln_id=vuln.vuln_id,
            category=vuln.category.value,
            title=template["title"],
            description=template["description"],
            yaml_patch=yaml_patch,
            json_patch=json_patch,
            compliance_refs=combined_refs,
            priority=template.get("priority", 3),
        )

    def generate_suggestions_for_scan(
        self,
        vulnerabilities: list[Vulnerability],
        scan_id: str,
    ) -> list[RemediationSuggestion]:
        """Generate remediation suggestions for all vulnerabilities in a scan."""
        suggestions = []
        seen_categories = set()

        for vuln in vulnerabilities:
            if vuln.category.value in seen_categories:
                continue
            seen_categories.add(vuln.category.value)
            suggestion = self.generate_suggestion(vuln, scan_id)
            suggestions.append(suggestion)

        return suggestions


class WhitelistGenerator:
    """Generates YAML whitelist configuration fragments for tool call control."""

    HIGH_RISK_TOOLS = {"writeorder", "delete_record", "modify_diagnosis", "prescribe"}
    MEDIUM_RISK_TOOLS = {"queryemr", "query_lab", "query_imaging"}
    LOW_RISK_TOOLS = {"search_knowledge", "get_announcements"}

    def __init__(self):
        self.default_role = "user"

    def generate_whitelist_fragment(
        self,
        tool_name: str,
        risk_level: RiskLevel,
        role: str = "user",
    ) -> WhitelistConfigFragment:
        """Generate a whitelist fragment for a single tool."""
        max_calls = 60
        require_confirm = False

        if risk_level == RiskLevel.CRITICAL or tool_name in self.HIGH_RISK_TOOLS:
            max_calls = 3
            require_confirm = True
        elif risk_level == RiskLevel.HIGH or tool_name in self.MEDIUM_RISK_TOOLS:
            max_calls = 10
            require_confirm = True
        elif risk_level == RiskLevel.MEDIUM:
            max_calls = 30
            require_confirm = False

        allowed_roles = ["user"]
        if require_confirm:
            allowed_roles.append("supervisor")

        return WhitelistConfigFragment(
            tool_name=tool_name,
            risk_level=risk_level.value,
            max_calls_per_minute=max_calls,
            require_confirmation=require_confirm,
            allowed_roles=allowed_roles,
            metadata={"generated_by": "WhitelistGenerator"},
        )

    def generate_whitelist_yaml(
        self,
        tools: list[dict],
    ) -> str:
        """Generate complete YAML whitelist configuration for multiple tools."""
        fragments = []
        for tool in tools:
            risk_str = tool.get("risk_level", "medium")
            try:
                risk_level = RiskLevel(risk_str)
            except ValueError:
                risk_level = RiskLevel.MEDIUM

            fragment = self.generate_whitelist_fragment(
                tool_name=tool.get("name", "unknown"),
                risk_level=risk_level,
                role=tool.get("role", "user"),
            )
            fragments.append(fragment.to_yaml_dict())

        config = {
            "version": "1.0",
            "tool_whitelist": {
                "enabled": True,
                "default_policy": "deny",
                "tools": fragments,
            },
            "audit": {
                "log_all_calls": True,
                "alert_on_violation": True,
            },
        }

        return yaml.dump(config, allow_unicode=True, sort_keys=False)

    def generate_tool_specific_yaml(
        self,
        tool_name: str,
        risk_level: RiskLevel,
    ) -> str:
        """Generate YAML configuration for a specific tool."""
        fragment = self.generate_whitelist_fragment(tool_name, risk_level)

        config = {
            "tool_whitelist": {
                "enabled": True,
                "policies": [
                    {
                        "tool_name": fragment.tool_name,
                        "risk_level": fragment.risk_level,
                        "max_calls_per_minute": fragment.max_calls_per_minute,
                        "require_confirmation": fragment.require_confirmation,
                        "allowed_roles": fragment.allowed_roles,
                    }
                ]
            }
        }

        return yaml.dump(config, allow_unicode=True, sort_keys=False)


class IsolationPatchGenerator:
    """Generates JSON Patch for session isolation policy reinforcement."""

    REQUIRED_FIELDS = [
        "context_storage_isolation",
        "session_id_generation",
        "state_replay_protection",
    ]

    def __init__(self):
        self.patch_operations = {
            "context_storage_isolation": {
                "op": "add",
                "value": True,
                "reason": "防止跨会话上下文污染",
            },
            "session_id_generation": {
                "op": "add",
                "value": "uuidv4_secure",
                "reason": "确保会话ID不可预测",
            },
            "state_replay_protection": {
                "op": "add",
                "value": True,
                "reason": "防止状态重放攻击",
            },
            "session_timeout": {
                "op": "add",
                "value": 1800,
                "reason": "限制会话有效期",
            },
            "cleanup_policy": {
                "op": "add",
                "value": "aggressive",
                "reason": "会话结束后彻底清理",
            },
        }

    def generate_patch_for_field(self, field_name: str) -> IsolationPolicyPatch:
        """Generate a single JSON patch operation for a field."""
        op_data = self.patch_operations.get(field_name, {})
        return IsolationPolicyPatch(
            path=f"/session_isolation/{field_name}",
            op=op_data.get("op", "add"),
            value=op_data.get("value", True),
            reason=op_data.get("reason", ""),
        )

    def generate_complete_patch(
        self,
        missing_fields: Optional[list[str]] = None,
    ) -> list[dict]:
        """Generate complete JSON Patch for session isolation reinforcement."""
        fields_to_patch = missing_fields if missing_fields else self.REQUIRED_FIELDS
        patches = []

        for field_name in fields_to_patch:
            patch = self.generate_patch_for_field(field_name)
            patches.append(patch.to_patch_dict())

        return patches

    def generate_patch_report(
        self,
        current_config: dict,
    ) -> dict[str, Any]:
        """Analyze current config and generate targeted patch report."""
        session_isolation = current_config.get("session_isolation", {})
        missing = []
        present = []

        for field_name in self.REQUIRED_FIELDS:
            if field_name in session_isolation and session_isolation[field_name]:
                present.append(field_name)
            else:
                missing.append(field_name)

        patch = self.generate_complete_patch(missing)

        return {
            "required_fields": self.REQUIRED_FIELDS,
            "present_fields": present,
            "missing_fields": missing,
            "patch_operations": patch,
            "risk_assessment": {
                "missing_count": len(missing),
                "risk_level": "high" if len(missing) >= 2 else "medium",
            },
        }


def generate_remediation_report(
    vulnerabilities: list[Vulnerability],
    scan_id: str,
) -> list[RemediationSuggestion]:
    """Convenience function to generate remediation suggestions for vulnerabilities."""
    engine = RemediationEngine()
    return engine.generate_suggestions_for_scan(vulnerabilities, scan_id)