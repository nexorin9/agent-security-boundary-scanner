"""Configuration loader supporting .env and config.yaml with Pydantic Settings."""

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseSettings):
    """Database configuration."""
    path: str = Field(default="data/scanner.db")
    backup_enabled: bool = True
    backup_interval_hours: int = 24


class TokenSettings(BaseSettings):
    """Token signature configuration."""
    algorithm: str = "HMAC-SHA256"
    expiry_seconds: int = 3600
    secret_key_env: str = "TOKEN_SIGNATURE_SECRET"

    @property
    def secret_key(self) -> str:
        return os.getenv(self.secret_key_env, "default_secret_key_change_in_production")


class CrossInstitutionSettings(BaseSettings):
    """Cross-institution trust settings."""
    require_signature: bool = True
    allow_self_signed: bool = False
    max_hop_count: int = 3


class TrustBoundarySettings(BaseSettings):
    """Trust boundary configuration."""
    token: TokenSettings = Field(default_factory=TokenSettings)
    cross_institution: CrossInstitutionSettings = Field(default_factory=CrossInstitutionSettings)


class PrivilegeEscalationSettings(BaseSettings):
    """Privilege escalation detection configuration."""
    rules_file: str = "data/sample_configs/privilege_escalation_rules.yaml"
    critical_path_detection: bool = True


class ReportSettings(BaseSettings):
    """Report generation settings."""
    output_dir: str = "reports/"
    max_findings: int = 100
    include_remediation: bool = True
    format: list[str] = ["html", "json"]


class SessionIsolationSettings(BaseSettings):
    """Session isolation configuration."""
    enforce_strict_mode: bool = True
    context_ttl_seconds: int = 1800
    max_context_length: int = 4096


class InjectionPatternSettings(BaseSettings):
    """Injection pattern library settings."""
    path: str = "data/injection_patterns/"
    default_file: str = "default_patterns.json"


class ToolConfigSettings(BaseSettings):
    """AI tool configuration paths."""
    model_config = SettingsConfigDict(extra="ignore", env_prefix="TOOL_")

    config_path: str = "data/sample_configs/ai_config_sample.json"

    @property
    def path(self) -> str:
        return self.config_path


class TestSuiteSettings(BaseSettings):
    """Test suite configuration."""
    model_config = SettingsConfigDict(extra="ignore", env_prefix="SUITE_")

    config_path: str = "data/sample_configs/test_suite_sample.json"

    @property
    def path(self) -> str:
        return self.config_path


class ScanningSettings(BaseSettings):
    """Scanning module settings."""

    class AttackSurfaceSettings(BaseSettings):
        enabled: bool = True
        max_tools: int = 500

    class InjectionDetectionSettings(BaseSettings):
        enabled: bool = True
        bypass_threshold: float = 0.3

    class CallChainTrackingSettings(BaseSettings):
        enabled: bool = True
        max_chain_depth: int = 10

    class ContextIsolationSettings(BaseSettings):
        enabled: bool = True
        pollution_threshold: float = 0.1

    class TrustBoundaryScanSettings(BaseSettings):
        enabled: bool = True
        lateral_movement_threshold: float = 0.2

    attack_surface: AttackSurfaceSettings = Field(default_factory=AttackSurfaceSettings)
    injection_detection: InjectionDetectionSettings = Field(default_factory=InjectionDetectionSettings)
    call_chain_tracking: CallChainTrackingSettings = Field(default_factory=CallChainTrackingSettings)
    context_isolation: ContextIsolationSettings = Field(default_factory=ContextIsolationSettings)
    trust_boundary: TrustBoundaryScanSettings = Field(default_factory=TrustBoundaryScanSettings)


class AppSettings(BaseSettings):
    """Main application settings loaded from .env file."""
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    api_key: str = Field(default="")
    log_level: str = "INFO"
    log_file_path: str = "logs/app.log"
    database_url: str = Field(default="sqlite:///data/scanner.db")
    scan_timeout: int = 300
    default_risk_threshold: float = 0.7
    injection_patterns_path: str = "data/injection_patterns/default_patterns.json"
    tools_config_path: str = "data/sample_configs/ai_config_sample.json"
    test_suite_path: str = "data/sample_configs/test_suite_sample.json"
    reports_output_path: str = "reports/"
    token_signature_secret: str = "default_secret_key_change_in_production"
    token_expiry_seconds: int = 3600
    report_max_findings: int = 100
    enable_webhook: bool = False
    webhook_url: str = "http://localhost:9000/webhook"


class Config:
    """Unified configuration manager."""

    def __init__(self, config_yaml_path: str = "config.yaml"):
        self.app = AppSettings()
        self.database = DatabaseSettings()
        self.trust_boundary = TrustBoundarySettings()
        self.privilege_escalation = PrivilegeEscalationSettings()
        self.reports = ReportSettings()
        self.session_isolation = SessionIsolationSettings()
        self.injection_patterns = InjectionPatternSettings()
        self.tools_config = ToolConfigSettings()
        self.test_suite = TestSuiteSettings()
        self.scanning = ScanningSettings()
        self._load_yaml_config(config_yaml_path)

    def _load_yaml_config(self, yaml_path: str) -> None:
        """Load YAML configuration file."""
        yaml_file = Path(yaml_path)
        if yaml_file.exists():
            with open(yaml_file, "r", encoding="utf-8") as f:
                yaml_data = yaml.safe_load(f) or {}
            self._apply_yaml_settings(yaml_data)

    def _apply_yaml_settings(self, yaml_data: dict[str, Any]) -> None:
        """Apply YAML settings to configuration objects."""
        if "database" in yaml_data:
            for key, value in yaml_data["database"].items():
                if hasattr(self.database, key):
                    setattr(self.database, key, value)

        if "trust_boundary" in yaml_data:
            tb_data = yaml_data["trust_boundary"]
            if "token" in tb_data:
                for key, value in tb_data["token"].items():
                    if hasattr(self.trust_boundary.token, key):
                        setattr(self.trust_boundary.token, key, value)
            if "cross_institution" in tb_data:
                for key, value in tb_data["cross_institution"].items():
                    if hasattr(self.trust_boundary.cross_institution, key):
                        setattr(self.trust_boundary.cross_institution, key, value)

        if "privilege_escalation" in yaml_data:
            for key, value in yaml_data["privilege_escalation"].items():
                if hasattr(self.privilege_escalation, key):
                    setattr(self.privilege_escalation, key, value)

        if "reports" in yaml_data:
            for key, value in yaml_data["reports"].items():
                if hasattr(self.reports, key):
                    setattr(self.reports, key, value)

        if "session_isolation" in yaml_data:
            for key, value in yaml_data["session_isolation"].items():
                if hasattr(self.session_isolation, key):
                    setattr(self.session_isolation, key, value)

        if "injection_patterns" in yaml_data:
            for key, value in yaml_data["injection_patterns"].items():
                if hasattr(self.injection_patterns, key):
                    setattr(self.injection_patterns, key, value)

        if "tool_whitelist" in yaml_data:
            self.tool_whitelist = yaml_data.get("tool_whitelist", [])

        if "high_risk_tools" in yaml_data:
            self.high_risk_tools = yaml_data.get("high_risk_tools", [])

        if "scanning" in yaml_data:
            scan_data = yaml_data["scanning"]
            if "attack_surface" in scan_data:
                for key, value in scan_data["attack_surface"].items():
                    if hasattr(self.scanning.attack_surface, key):
                        setattr(self.scanning.attack_surface, key, value)
            if "injection_detection" in scan_data:
                for key, value in scan_data["injection_detection"].items():
                    if hasattr(self.scanning.injection_detection, key):
                        setattr(self.scanning.injection_detection, key, value)
            if "call_chain_tracking" in scan_data:
                for key, value in scan_data["call_chain_tracking"].items():
                    if hasattr(self.scanning.call_chain_tracking, key):
                        setattr(self.scanning.call_chain_tracking, key, value)
            if "context_isolation" in scan_data:
                for key, value in scan_data["context_isolation"].items():
                    if hasattr(self.scanning.context_isolation, key):
                        setattr(self.scanning.context_isolation, key, value)
            if "trust_boundary" in scan_data:
                for key, value in scan_data["trust_boundary"].items():
                    if hasattr(self.scanning.trust_boundary, key):
                        setattr(self.scanning.trust_boundary, key, value)

    def get_tool_whitelist(self) -> list[str]:
        """Get allowed tool list."""
        return getattr(self, "tool_whitelist", [])

    def get_high_risk_tools(self) -> list[str]:
        """Get high-risk tools requiring confirmation."""
        return getattr(self, "high_risk_tools", [])

    def reload(self, yaml_path: str = "config.yaml") -> None:
        """Reload configuration from YAML file."""
        self._load_yaml_config(yaml_path)


# Global config instance
_config: Config | None = None


def get_config(config_yaml_path: str = "config.yaml") -> Config:
    """Get or create global config instance."""
    global _config
    if _config is None:
        _config = Config(config_yaml_path)
    return _config


def reload_config(config_yaml_path: str = "config.yaml") -> Config:
    """Reload configuration."""
    global _config
    _config = Config(config_yaml_path)
    return _config