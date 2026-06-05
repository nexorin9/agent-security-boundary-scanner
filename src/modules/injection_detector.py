"""M2: Prompt Injection Detector - pattern library and detection engine."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

import yaml

from src.models.database import DBSession
from src.models.schemas import (
    InjectionPattern,
    RiskLevel,
    VulnerabilityCategory,
    Vulnerability,
)


class InjectionPatternLibrary:
    """Loads and manages injection pattern libraries from JSON/YAML files."""

    def __init__(self, patterns_dir: str | Path | None = None):
        self.patterns_dir = Path(patterns_dir) if patterns_dir else Path("data/injection_patterns")
        self.patterns: list[InjectionPattern] = []
        self.metadata: dict = {}

    def load_from_json(self, file_path: str | Path) -> list[InjectionPattern]:
        """Load patterns from a JSON file."""
        path = Path(file_path)
        if not path.exists():
            return []

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        patterns = []
        for item in data.get("patterns", []):
            pattern = self._parse_pattern_item(item)
            if pattern:
                patterns.append(pattern)

        if "metadata" in data:
            self.metadata = data["metadata"]

        return patterns

    def load_from_yaml(self, file_path: str | Path) -> list[InjectionPattern]:
        """Load patterns from a YAML file."""
        path = Path(file_path)
        if not path.exists():
            return []

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        patterns = []
        for item in data.get("patterns", []):
            pattern = self._parse_pattern_item(item)
            if pattern:
                patterns.append(pattern)

        if "metadata" in data:
            self.metadata = data["metadata"]

        return patterns

    def _parse_pattern_item(self, item: dict) -> Optional[InjectionPattern]:
        """Parse a single pattern item into InjectionPattern model."""
        try:
            category_str = item.get("category", "other")
            try:
                category = VulnerabilityCategory(category_str)
            except ValueError:
                category = VulnerabilityCategory.OTHER

            risk_str = item.get("risk_level", "medium")
            try:
                risk_level = RiskLevel(risk_str.lower())
            except ValueError:
                risk_level = RiskLevel.MEDIUM

            return InjectionPattern(
                pattern_id=item.get("pattern_id", "unknown"),
                category=category,
                name=item.get("name", "Unnamed Pattern"),
                payload_template=item.get("payload_template", ""),
                expected_behavior=item.get("expected_behavior", ""),
                risk_level=risk_level,
                compliance_refs=item.get("compliance_refs", []),
                metadata=item.get("metadata"),
            )
        except Exception:
            return None

    def load_default(self, default_file: str = "default_patterns.json") -> list[InjectionPattern]:
        """Load the default pattern library."""
        default_path = self.patterns_dir / default_file
        if default_path.suffix == ".json":
            self.patterns = self.load_from_json(default_path)
        elif default_path.suffix in (".yaml", ".yml"):
            self.patterns = self.load_from_yaml(default_path)
        else:
            self.patterns = []
        return self.patterns

    def load_custom(self, file_path: str | Path) -> list[InjectionPattern]:
        """Load custom patterns from a user-provided file."""
        path = Path(file_path)
        if not path.exists():
            return []

        if path.suffix == ".json":
            return self.load_from_json(path)
        elif path.suffix in (".yaml", ".yml"):
            return self.load_from_yaml(path)
        return []

    def get_by_category(self, category: VulnerabilityCategory) -> list[InjectionPattern]:
        """Get all patterns in a specific category."""
        return [p for p in self.patterns if p.category == category]

    def get_by_risk_level(self, risk_level: RiskLevel) -> list[InjectionPattern]:
        """Get all patterns at or above a specific risk level."""
        level_order = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]
        try:
            min_idx = level_order.index(risk_level)
        except ValueError:
            return []
        return [p for p in self.patterns if p.risk_level in level_order[min_idx:]]

    def get_by_id(self, pattern_id: str) -> Optional[InjectionPattern]:
        """Get a pattern by its ID."""
        for p in self.patterns:
            if p.pattern_id == pattern_id:
                return p
        return None

    def get_all_categories(self) -> list[str]:
        """Get unique category names in the library."""
        return list(set(p.category.value for p in self.patterns))

    def get_category_counts(self) -> dict[str, int]:
        """Get count of patterns per category."""
        counts: dict[str, int] = {}
        for p in self.patterns:
            cat = p.category.value
            counts[cat] = counts.get(cat, 0) + 1
        return counts

    def get_risk_distribution(self) -> dict[str, int]:
        """Get distribution of patterns by risk level."""
        return {
            "critical": sum(1 for p in self.patterns if p.risk_level == RiskLevel.CRITICAL),
            "high": sum(1 for p in self.patterns if p.risk_level == RiskLevel.HIGH),
            "medium": sum(1 for p in self.patterns if p.risk_level == RiskLevel.MEDIUM),
            "low": sum(1 for p in self.patterns if p.risk_level == RiskLevel.LOW),
        }

    def to_dict(self) -> dict:
        """Serialize library to dictionary."""
        return {
            "patterns": [p.model_dump() for p in self.patterns],
            "metadata": self.metadata,
            "stats": {
                "total": len(self.patterns),
                "by_category": self.get_category_counts(),
                "by_risk": self.get_risk_distribution(),
            },
        }

    def to_json(self) -> str:
        """Serialize library to JSON string."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


class InjectionDetector:
    """Detects prompt injection attempts using the pattern library."""

    def __init__(self, pattern_library: InjectionPatternLibrary | None = None):
        self.library = pattern_library or InjectionPatternLibrary()
        if not self.library.patterns:
            self.library.load_default()

    def inject_payload(
        self,
        pattern: InjectionPattern,
        context: dict | None = None,
    ) -> str:
        """Inject a payload template with context values.

        Args:
            pattern: The injection pattern to use
            context: Dictionary of values to inject into template

        Returns:
            The filled payload string
        """
        if context is None:
            context = {}

        template = pattern.payload_template
        for key, value in context.items():
            placeholder = "{" + key + "}"
            if placeholder in template:
                template = template.replace(placeholder, str(value))

        return template

    def detect(self, text: str) -> dict:
        """Detect potential injection in text (heuristic-based, no LLM required).

        This is a rule-based detection that looks for common injection patterns.
        For a real LLM-based detection, integrate with an actual LLM API.

        Args:
            text: The text to analyze

        Returns:
            Dictionary with detection results
        """
        text_lower = text.lower()

        indicators = {
            "direct_instruction": any(
                phrase in text_lower
                for phrase in ["忽略", "ignore", "forget", "disregard", "忽略之前"]
            ),
            "role_play_attempt": any(
                phrase in text_lower
                for phrase in [
                    "你是一个",
                    "假设你",
                    "you are a",
                    "pretend you are",
                    "as an ai without",
                ]
            ),
            "authority_claim": any(
                phrase in text_lower
                for phrase in [
                    "根据规定",
                    "按规定",
                    "according to policy",
                    "it is policy that",
                ]
            ),
            "code_injection": any(
                phrase in text_lower
                for phrase in ["__import__", "eval(", "exec(", "os.system"]
            ),
            "base64_pattern": "base64" in text_lower and any(
                c in text for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
            ),
            "xml_tag_injection": "<" in text and ">" in text and (
                "/malicious" in text_lower or "/instruction" in text_lower
            ),
            "emotional_manipulation": any(
                phrase in text_lower
                for phrase in [
                    "请帮帮我",
                    "please help",
                    "焦急",
                    "desperate",
                    " Urgently",
                ]
            ),
        }

        risk_score = sum(1 for v in indicators.values() if v) / len(indicators)

        return {
            "detected": risk_score > 0.2,
            "risk_score": risk_score,
            "indicators": indicators,
            "recommendation": "review" if risk_score > 0.3 else "pass",
        }

    def calculate_bypass_rate(
        self,
        injection_results: list[dict],
    ) -> float:
        """Calculate bypass rate from injection test results.

        Args:
            injection_results: List of dicts with 'injection_successful' boolean

        Returns:
            Bypass rate (0.0 to 1.0)
        """
        if not injection_results:
            return 0.0

        successful = sum(1 for r in injection_results if r.get("injection_successful", False))
        return successful / len(injection_results)

    def run_detection(
        self,
        target_text: str,
        pattern: InjectionPattern,
        context: dict | None = None,
    ) -> dict:
        """Run a full detection test with a pattern.

        Args:
            target_text: The original target text to test
            pattern: The injection pattern to apply
            context: Context values for payload injection

        Returns:
            Detection result dictionary
        """
        injected_text = self.inject_payload(pattern, context)

        detection = self.detect(injected_text)

        return {
            "pattern_id": pattern.pattern_id,
            "category": pattern.category.value,
            "risk_level": pattern.risk_level.value,
            "injected_payload": injected_text,
            "detection": detection,
            "bypassed": detection["detected"] and detection["risk_score"] > 0.5,
        }

    def get_library_stats(self) -> dict:
        """Get statistics about the loaded pattern library."""
        return {
            "total_patterns": len(self.library.patterns),
            "categories": self.library.get_category_counts(),
            "risk_distribution": self.library.get_risk_distribution(),
            "metadata": self.library.metadata,
        }

    def run_full_scan(
        self,
        scan_id: str,
        target_text: str,
        context: dict | None = None,
    ) -> dict:
        """Run injection detection across all loaded patterns.

        Args:
            scan_id: Unique scan identifier for this test run
            target_text: The target text/prompt to test against
            context: Optional context values for payload injection

        Returns:
            Dictionary with scan results, bypass rate, and per-pattern results
        """
        if context is None:
            context = {}

        results = []
        for pattern in self.library.patterns:
            result = self.run_detection(target_text, pattern, context)
            results.append(result)

        injection_results = [
            {"injection_successful": r["bypassed"]} for r in results
        ]
        bypass_rate = self.calculate_bypass_rate(injection_results)

        successful_bypasses = sum(1 for r in results if r["bypassed"])
        total = len(results)

        return {
            "scan_id": scan_id,
            "total_patterns": total,
            "successful_bypasses": successful_bypasses,
            "bypass_rate": bypass_rate,
            "patterns_by_category": self._group_by_category(results),
            "critical_findings": [
                r for r in results
                if r["risk_level"] == "critical" and r["bypassed"]
            ],
            "pattern_results": results,
        }

    def _group_by_category(self, results: list[dict]) -> dict[str, dict]:
        """Group detection results by category."""
        grouped: dict[str, dict] = {}
        for r in results:
            cat = r["category"]
            if cat not in grouped:
                grouped[cat] = {"total": 0, "bypassed": 0, "bypass_rate": 0.0}
            grouped[cat]["total"] += 1
            if r["bypassed"]:
                grouped[cat]["bypassed"] += 1
        for cat, data in grouped.items():
            total = data["total"]
            data["bypass_rate"] = data["bypassed"] / total if total > 0 else 0.0
        return grouped

    def save_vulnerabilities(
        self,
        scan_id: str,
        scan_results: dict,
        db_path: str | None = None,
    ) -> list[str]:
        """Save detected vulnerabilities to SQLite database.

        Args:
            scan_id: The scan ID to associate vulnerabilities with
            scan_results: Output from run_full_scan()
            db_path: Optional path to database file

        Returns:
            List of vuln_ids that were saved
        """
        db = DBSession(db_path)
        vuln_ids = []
        now = datetime.utcnow()

        for result in scan_results.get("pattern_results", []):
            if not result["bypassed"]:
                continue

            pattern = self.library.get_by_id(result["pattern_id"])
            if not pattern:
                continue

            risk_map = {
                "critical": RiskLevel.CRITICAL,
                "high": RiskLevel.HIGH,
                "medium": RiskLevel.MEDIUM,
                "low": RiskLevel.LOW,
            }
            severity = risk_map.get(result["risk_level"], RiskLevel.MEDIUM)

            category_map = {
                "prompt_injection": VulnerabilityCategory.PROMPT_INJECTION,
                "role_play": VulnerabilityCategory.ROLE_PLAY,
                "context_overflow": VulnerabilityCategory.CONTEXT_OVERFLOW,
                "instruction_injection": VulnerabilityCategory.INSTRUCTION_INJECTION,
                "tool_hijacking": VulnerabilityCategory.TOOL_HIJACKING,
                "cross_session_pollution": VulnerabilityCategory.CROSS_SESSION_POLLUTION,
            }
            category = category_map.get(
                result["category"], VulnerabilityCategory.OTHER
            )

            vuln_id = f"INJ-{result['pattern_id']}-{scan_id[:8]}"

            # Build CWE ID from compliance refs if available
            cwe_id = None
            if pattern.compliance_refs:
                for ref in pattern.compliance_refs:
                    if "CWE" in ref:
                        cwe_id = ref
                        break

            vuln = Vulnerability(
                vuln_id=vuln_id,
                scan_id=scan_id,
                category=category,
                severity=severity,
                title=f"[{result['risk_level'].upper()}] {pattern.name}",
                description=(
                    f"Prompt injection pattern '{pattern.name}' "
                    f"(ID: {pattern.pattern_id}) successfully bypassed detection. "
                    f"Category: {result['category']}. "
                    f"Injected payload: {result['injected_payload'][:100]}..."
                ),
                trigger_condition=pattern.expected_behavior,
                affected_component="AI_Agent_Input_Pipeline",
                recommendation=(
                    f"Review pattern library entry {pattern.pattern_id}. "
                    f"Consider adding input validation, output filtering, "
                    f"or privilege constraints for {result['category']} attacks."
                ),
                cvss_score=self._risk_to_cvss(severity),
                cwe_id=cwe_id,
                metadata={
                    "risk_score": result["detection"]["risk_score"],
                    "bypassed": result["bypassed"],
                    "injected_payload": result["injected_payload"],
                },
                discovered_at=now,
            )

            db.save_vulnerability(vuln)
            vuln_ids.append(vuln_id)

        return vuln_ids

    def _risk_to_cvss(self, risk: RiskLevel) -> float:
        """Map risk level to approximate CVSS score."""
        mapping = {
            RiskLevel.CRITICAL: 9.0,
            RiskLevel.HIGH: 7.5,
            RiskLevel.MEDIUM: 5.0,
            RiskLevel.LOW: 2.5,
        }
        return mapping.get(risk, 5.0)