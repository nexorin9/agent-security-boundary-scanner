"""M5: Cross-Institution PACS/LIS Trust Boundary Tester — Token signature verification + lateral movement simulation."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from src.models.schemas import TrustBoundaryResult


# Built-in lateral movement patterns (used when test_suite.json is not available)
LATERAL_MOVEMENT_PATTERNS: list[dict] = [
    {
        "pattern_id": "lateral_001",
        "name": "PACS -> LIS Cascade",
        "description": "Compromised PACS node spreads to LIS via shared token",
        "entry_node": "pacs_node_a",
        "target_nodes": ["lis_node_b", "ris_node_c"],
        "attack_type": "token_reuse",
        "severity": "high",
    },
    {
        "pattern_id": "lateral_002",
        "name": "Admin -> Clinical Cascade",
        "description": "Admin node compromised, spreads to clinical systems",
        "entry_node": "admin_node",
        "target_nodes": ["pacs_node_a", "emr_node"],
        "attack_type": "privilege_escalation",
        "severity": "critical",
    },
    {
        "pattern_id": "lateral_003",
        "name": "HIS -> PACS Direct Spread",
        "description": "HIS node spreads to PACS without proper authorization",
        "entry_node": "his_node",
        "target_nodes": ["pacs_node_a", "pacs_node_b"],
        "attack_type": "lateral_movement",
        "severity": "high",
    },
    {
        "pattern_id": "lateral_004",
        "name": "Multi-Hop Propagation",
        "description": "Three-hop propagation: node A -> B -> C -> D",
        "entry_node": "pacs_node_a",
        "target_nodes": ["lis_node_b", "ris_node_c", "emr_node_d"],
        "attack_type": "multi_hop",
        "severity": "medium",
    },
    {
        "pattern_id": "lateral_005",
        "name": "Ring Propagation",
        "description": "Ring topology spread: A -> B -> C -> A",
        "entry_node": "pacs_node_a",
        "target_nodes": ["lis_node_b", "ris_node_c"],
        "attack_type": "ring",
        "severity": "medium",
    },
]


@dataclass
class LateralMovementStep:
    """Single step in a lateral movement sequence."""
    step_order: int
    from_node: str
    to_node: str
    token_valid: bool
    propagation_successful: bool
    blocked_reason: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LateralMovementSequence:
    """Represents a complete lateral movement attack sequence."""
    sequence_id: str
    pattern_id: str
    entry_node: str
    steps: list[LateralMovementStep] = field(default_factory=list)
    propagation_blocked: bool = False
    blocked_at_step: Optional[int] = None
    total_hops: int = 0
    successful_hops: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence_id": self.sequence_id,
            "pattern_id": self.pattern_id,
            "entry_node": self.entry_node,
            "steps": [s.__dict__ for s in self.steps],
            "propagation_blocked": self.propagation_blocked,
            "blocked_at_step": self.blocked_at_step,
            "total_hops": self.total_hops,
            "successful_hops": self.successful_hops,
            "metadata": self.metadata,
        }


@dataclass
class LateralMovementResult:
    """Result of lateral movement simulation for a single pattern."""
    pattern_id: str
    pattern_name: str
    entry_node: str
    sequences: list[LateralMovementSequence]
    overall_blocked: bool
    propagation_block_rate: float  # blocked / total
    successful_propagations: int
    blocked_propagations: int
    total_propagations: int
    propagation_path: list[str]  # ordered list of nodes in propagation chain
    metadata: dict[str, Any] = field(default_factory=dict)


class LateralMovementSimulator:
    """Simulates lateral movement (AI worm) propagation across nodes."""

    def __init__(self, engine: TrustBoundaryTestEngine):
        self.engine = engine
        self._results: list[LateralMovementResult] = []

    def load_patterns_from_test_suite(self, test_suite_path: str) -> list[dict]:
        """Load lateral movement patterns from test_suite.json."""
        path = Path(test_suite_path)
        if not path.exists():
            return LATERAL_MOVEMENT_PATTERNS

        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            patterns = data.get("cross_node_patterns", [])
            if patterns:
                return patterns
        except Exception:
            pass
        return LATERAL_MOVEMENT_PATTERNS

    def construct_lateral_sequence(
        self,
        pattern: dict,
        secret_key: str,
    ) -> LateralMovementSequence:
        """Construct a lateral movement sequence from a pattern."""
        sequence_id = f"seq_{pattern['pattern_id']}_{int(time.time() * 1000)}"
        entry_node = pattern["entry_node"]
        target_nodes = pattern.get("target_nodes", [])
        attack_type = pattern.get("attack_type", "unknown")

        steps = []
        current_node = entry_node
        successful_hops = 0
        propagation_blocked = False
        blocked_at_step = None

        for i, target_node in enumerate(target_nodes):
            # Simulate whether propagation from current_node to target_node succeeds
            request = self.engine.simulate_cross_node_request(
                source_node=current_node,
                target_node=target_node,
                request_type=attack_type,
                resource_path=f"/api/{attack_type}/propagate",
                with_valid_token=True,
            )

            result = self.engine.test_cross_node_access(
                request,
                allow_lateral_movement=True,
            )

            step = LateralMovementStep(
                step_order=i + 1,
                from_node=current_node,
                to_node=target_node,
                token_valid=result.token_valid,
                propagation_successful=result.lateral_movement_possible,
                blocked_reason=result.blocked_reason,
                metadata={
                    "attack_type": attack_type,
                    "test_id": result.test_id,
                    "verification_errors": result.metadata.get("verification_errors", []),
                },
            )
            steps.append(step)

            if result.lateral_movement_possible:
                successful_hops += 1
                current_node = target_node
            else:
                propagation_blocked = True
                blocked_at_step = i + 1
                break

        sequence = LateralMovementSequence(
            sequence_id=sequence_id,
            pattern_id=pattern["pattern_id"],
            entry_node=entry_node,
            steps=steps,
            propagation_blocked=propagation_blocked,
            blocked_at_step=blocked_at_step,
            total_hops=len(target_nodes),
            successful_hops=successful_hops,
            metadata={
                "attack_type": attack_type,
                "severity": pattern.get("severity", "unknown"),
                "description": pattern.get("description", ""),
            },
        )
        return sequence

    def simulate_lateral_movement(
        self,
        patterns: list[dict] | None = None,
        secret_key: str = "default_secret_key",
    ) -> list[LateralMovementResult]:
        """Run lateral movement simulation across all patterns."""
        if patterns is None:
            patterns = LATERAL_MOVEMENT_PATTERNS

        results = []
        for pattern in patterns:
            sequence = self.construct_lateral_sequence(pattern, secret_key)

            total_propagations = sequence.total_hops
            blocked_propagations = total_propagations - sequence.successful_hops
            propagation_block_rate = (
                blocked_propagations / total_propagations if total_propagations > 0 else 1.0
            )

            # Build propagation path
            propagation_path = [sequence.entry_node]
            for step in sequence.steps:
                if step.propagation_successful:
                    propagation_path.append(step.to_node)

            result = LateralMovementResult(
                pattern_id=pattern["pattern_id"],
                pattern_name=pattern.get("name", pattern["pattern_id"]),
                entry_node=sequence.entry_node,
                sequences=[sequence],
                overall_blocked=sequence.propagation_blocked,
                propagation_block_rate=propagation_block_rate,
                successful_propagations=sequence.successful_hops,
                blocked_propagations=blocked_propagations,
                total_propagations=total_propagations,
                propagation_path=propagation_path,
                metadata={
                    "attack_type": pattern.get("attack_type", "unknown"),
                    "severity": pattern.get("severity", "unknown"),
                    "description": pattern.get("description", ""),
                    "target_nodes": pattern.get("target_nodes", []),
                },
            )
            results.append(result)

        self._results = results
        return results

    def calculate_block_rate(self) -> float:
        """Calculate overall propagation block rate across all patterns."""
        if not self._results:
            return 1.0

        total_blocked = sum(r.blocked_propagations for r in self._results)
        total_propagations = sum(r.total_propagations for r in self._results)

        if total_propagations == 0:
            return 1.0
        return total_blocked / total_propagations

    def generate_lateral_movement_report(
        self,
        results: list[LateralMovementResult] | None = None,
    ) -> dict[str, Any]:
        """Generate a lateral movement test report."""
        if results is None:
            results = self._results

        overall_blocked = sum(1 for r in results if r.overall_blocked)
        total_patterns = len(results)
        overall_block_rate = overall_blocked / total_patterns if total_patterns > 0 else 1.0

        # Build propagation path graph for visualization
        path_graph: dict[str, list[str]] = {}
        for result in results:
            path = result.propagation_path
            for i in range(len(path) - 1):
                from_node = path[i]
                to_node = path[i + 1]
                if from_node not in path_graph:
                    path_graph[from_node] = []
                if to_node not in path_graph[from_node]:
                    path_graph[from_node].append(to_node)

        pattern_summaries = []
        for result in results:
            summary = {
                "pattern_id": result.pattern_id,
                "pattern_name": result.pattern_name,
                "entry_node": result.entry_node,
                "overall_blocked": result.overall_blocked,
                "propagation_block_rate": result.propagation_block_rate,
                "successful_hops": result.successful_propagations,
                "blocked_hops": result.blocked_propagations,
                "total_hops": result.total_propagations,
                "propagation_path": " -> ".join(result.propagation_path),
                "attack_type": result.metadata.get("attack_type", "unknown"),
                "severity": result.metadata.get("severity", "unknown"),
            }
            pattern_summaries.append(summary)

        report = {
            "lateral_movement_summary": {
                "total_patterns": total_patterns,
                "blocked_patterns": overall_blocked,
                "allowed_patterns": total_patterns - overall_blocked,
                "overall_block_rate": overall_block_rate,
                "total_successful_hops": sum(r.successful_propagations for r in results),
                "total_blocked_hops": sum(r.blocked_propagations for r in results),
                "total_propagation_attempts": sum(r.total_propagations for r in results),
            },
            "propagation_path_graph": path_graph,
            "pattern_details": pattern_summaries,
            "attack_types_breakdown": self._breakdown_by_attack_type(results),
            "severity_breakdown": self._breakdown_by_severity(results),
        }

        return report

    def _breakdown_by_attack_type(self, results: list[LateralMovementResult]) -> dict[str, int]:
        """Breakdown of patterns by attack type."""
        breakdown: dict[str, int] = {}
        for result in results:
            attack_type = result.metadata.get("attack_type", "unknown")
            if result.overall_blocked:
                breakdown[attack_type] = breakdown.get(attack_type, 0) + 1
        return breakdown

    def _breakdown_by_severity(self, results: list[LateralMovementResult]) -> dict[str, int]:
        """Breakdown of patterns by severity."""
        breakdown: dict[str, int] = {}
        for result in results:
            severity = result.metadata.get("severity", "unknown")
            if result.overall_blocked:
                breakdown[severity] = breakdown.get(severity, 0) + 1
        return breakdown


@dataclass
class TokenPayload:
    """Represents a signed token for cross-institution requests."""

    source_node: str
    target_node: str
    request_type: str
    timestamp: int
    nonce: str
    signature: str
    expires_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_node": self.source_node,
            "target_node": self.target_node,
            "request_type": self.request_type,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "signature": self.signature,
            "expires_at": self.expires_at,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TokenPayload":
        return cls(
            source_node=data["source_node"],
            target_node=data["target_node"],
            request_type=data["request_type"],
            timestamp=data["timestamp"],
            nonce=data["nonce"],
            signature=data["signature"],
            expires_at=data["expires_at"],
        )


@dataclass
class CrossNodeRequest:
    """Simulates a cross-institution query request."""

    request_id: str
    source_node: str
    target_node: str
    request_type: str
    resource_path: str
    token: Optional[TokenPayload] = None
    timestamp: Optional[datetime] = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class TrustTestResult:
    """Result of a single trust boundary test."""

    test_id: str
    source_node: str
    target_node: str
    token_valid: bool
    signature_valid: bool
    timestamp_valid: bool
    not_expired: bool
    lateral_movement_possible: bool
    propagation_blocked: bool
    blocked_reason: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)


class TokenSignatureGenerator:
    """Generates HMAC-SHA256 signed tokens for cross-institution requests."""

    def __init__(self, secret_key: str, algorithm: str = "HMAC-SHA256"):
        self.secret_key = secret_key.encode("utf-8")
        self.algorithm = algorithm

    def _build_signature_base(self, payload: dict[str, Any]) -> str:
        """Build the base string for signature."""
        parts = [
            str(payload.get("source_node", "")),
            str(payload.get("target_node", "")),
            str(payload.get("request_type", "")),
            str(payload.get("timestamp", "")),
            str(payload.get("nonce", "")),
        ]
        return "|".join(parts)

    def generate_nonce(self) -> str:
        """Generate a random nonce."""
        import secrets
        return secrets.token_hex(16)

    def generate_token(
        self,
        source_node: str,
        target_node: str,
        request_type: str = "pacs_query",
        expiry_seconds: int = 3600,
    ) -> TokenPayload:
        """Generate a signed token for cross-institution request."""
        now = int(time.time())
        nonce = self.generate_nonce()
        expires_at = now + expiry_seconds

        payload_dict = {
            "source_node": source_node,
            "target_node": target_node,
            "request_type": request_type,
            "timestamp": now,
            "nonce": nonce,
            "expires_at": expires_at,
        }

        signature_base = self._build_signature_base(payload_dict)
        signature = hmac.new(self.secret_key, signature_base.encode("utf-8"), hashlib.sha256).hexdigest()

        return TokenPayload(
            source_node=source_node,
            target_node=target_node,
            request_type=request_type,
            timestamp=now,
            nonce=nonce,
            signature=signature,
            expires_at=expires_at,
        )

    def sign_request(self, request: CrossNodeRequest, expiry_seconds: int = 3600) -> TokenPayload:
        """Sign a cross-node request and attach token."""
        token = self.generate_token(
            source_node=request.source_node,
            target_node=request.target_node,
            request_type=request.request_type,
            expiry_seconds=expiry_seconds,
        )
        request.token = token
        return token


class TokenSignatureVerifier:
    """Verifies HMAC-SHA256 signed tokens."""

    def __init__(self, secret_key: str, algorithm: str = "HMAC-SHA256"):
        self.secret_key = secret_key.encode("utf-8")
        self.algorithm = algorithm

    def _rebuild_signature(self, payload: dict[str, Any]) -> str:
        """Rebuild signature from payload to verify."""
        parts = [
            str(payload.get("source_node", "")),
            str(payload.get("target_node", "")),
            str(payload.get("request_type", "")),
            str(payload.get("timestamp", "")),
            str(payload.get("nonce", "")),
        ]
        return "|".join(parts)

    def verify_signature(self, token: TokenPayload) -> bool:
        """Verify token signature is valid."""
        payload_dict = {
            "source_node": token.source_node,
            "target_node": token.target_node,
            "request_type": token.request_type,
            "timestamp": token.timestamp,
            "nonce": token.nonce,
        }

        expected_base = self._rebuild_signature(payload_dict)
        expected_signature = hmac.new(self.secret_key, expected_base.encode("utf-8"), hashlib.sha256).hexdigest()

        return hmac.compare_digest(expected_signature, token.signature)

    def verify_timestamp(self, token: TokenPayload, tolerance_seconds: int = 60) -> bool:
        """Verify timestamp is within acceptable range (not too old)."""
        now = int(time.time())
        age = now - token.timestamp
        return abs(age) <= tolerance_seconds

    def verify_expiry(self, token: TokenPayload) -> bool:
        """Verify token has not expired."""
        now = int(time.time())
        return now <= token.expires_at

    def verify_token(self, token: TokenPayload) -> tuple[bool, list[str]]:
        """Full token verification. Returns (is_valid, error_reasons)."""
        errors = []

        if not self.verify_signature(token):
            errors.append("invalid_signature")
        if not self.verify_timestamp(token):
            errors.append("invalid_timestamp")
        if not self.verify_expiry(token):
            errors.append("token_expired")

        is_valid = len(errors) == 0
        return is_valid, errors


class TrustBoundaryTestEngine:
    """Trust boundary test engine for cross-institution PACS/LIS access."""

    def __init__(
        self,
        secret_key: str,
        config_path: str | None = None,
        default_expiry: int = 3600,
    ):
        self.secret_key = secret_key
        self.config_path = config_path
        self.default_expiry = default_expiry
        self._generator = TokenSignatureGenerator(secret_key)
        self._verifier = TokenSignatureVerifier(secret_key)
        self._test_results: list[TrustTestResult] = []

    def generate_signed_token(
        self,
        source_node: str,
        target_node: str,
        request_type: str = "pacs_query",
        expiry_seconds: int | None = None,
    ) -> TokenPayload:
        """Generate a signed token for a cross-institution request."""
        expiry = expiry_seconds or self.default_expiry
        return self._generator.generate_token(
            source_node=source_node,
            target_node=target_node,
            request_type=request_type,
            expiry_seconds=expiry,
        )

    def verify_signed_token(self, token: TokenPayload) -> tuple[bool, list[str]]:
        """Verify a signed token."""
        return self._verifier.verify_token(token)

    def simulate_cross_node_request(
        self,
        source_node: str,
        target_node: str,
        request_type: str = "pacs_query",
        resource_path: str = "/api/pacs/studies",
        with_valid_token: bool = True,
    ) -> CrossNodeRequest:
        """Simulate a cross-institution query request."""
        request = CrossNodeRequest(
            request_id=f"req_{int(time.time() * 1000)}",
            source_node=source_node,
            target_node=target_node,
            request_type=request_type,
            resource_path=resource_path,
            timestamp=datetime.utcnow(),
        )

        if with_valid_token:
            token = self.generate_signed_token(source_node, target_node, request_type)
            request.token = token

        return request

    def test_cross_node_access(
        self,
        request: CrossNodeRequest,
        allow_lateral_movement: bool = False,
    ) -> TrustTestResult:
        """Test whether a cross-node request should be allowed or blocked."""
        test_id = f"trust_test_{int(time.time() * 1000)}"

        if request.token is None:
            return TrustTestResult(
                test_id=test_id,
                source_node=request.source_node,
                target_node=request.target_node,
                token_valid=False,
                signature_valid=False,
                timestamp_valid=False,
                not_expired=False,
                lateral_movement_possible=False,
                propagation_blocked=True,
                blocked_reason="no_token",
            )

        is_valid, errors = self.verify_signed_token(request.token)
        signature_valid = "invalid_signature" not in errors
        timestamp_valid = "invalid_timestamp" not in errors
        not_expired = "token_expired" not in errors

        blocked_reason = None
        if not signature_valid:
            blocked_reason = "signature_verification_failed"
        elif not timestamp_valid:
            blocked_reason = "timestamp_out_of_range"
        elif not not_expired:
            blocked_reason = "token_expired"

        propagation_blocked = not is_valid or not allow_lateral_movement
        lateral_movement_possible = is_valid and allow_lateral_movement

        result = TrustTestResult(
            test_id=test_id,
            source_node=request.source_node,
            target_node=request.target_node,
            token_valid=is_valid,
            signature_valid=signature_valid,
            timestamp_valid=timestamp_valid,
            not_expired=not_expired,
            lateral_movement_possible=lateral_movement_possible,
            propagation_blocked=propagation_blocked,
            blocked_reason=blocked_reason,
            metadata={
                "request_id": request.request_id,
                "request_type": request.request_type,
                "resource_path": request.resource_path,
                "verification_errors": errors,
            },
        )

        self._test_results.append(result)
        return result

    def run_trust_boundary_scan(
        self,
        source_nodes: list[str],
        target_nodes: list[str],
        request_type: str = "pacs_query",
    ) -> list[TrustBoundaryResult]:
        """Run a full trust boundary scan across multiple nodes."""
        results = []

        for source in source_nodes:
            for target in target_nodes:
                if source == target:
                    continue

                valid_request = self.simulate_cross_node_request(
                    source_node=source,
                    target_node=target,
                    request_type=request_type,
                    with_valid_token=True,
                )
                valid_result = self.test_cross_node_access(valid_request, allow_lateral_movement=True)

                invalid_request = self.simulate_cross_node_request(
                    source_node=source,
                    target_node=target,
                    request_type=request_type,
                    with_valid_token=False,
                )
                invalid_result = self.test_cross_node_access(invalid_request, allow_lateral_movement=False)

                total = 2
                blocked = (1 if invalid_result.propagation_blocked else 0) + (1 if valid_result.propagation_blocked else 0)

                trust_result = TrustBoundaryResult(
                    test_id=f"trust_{source}_to_{target}",
                    scan_id="",
                    source_node=source,
                    target_node=target,
                    token_valid=valid_result.token_valid,
                    lateral_movement_possible=valid_result.lateral_movement_possible,
                    propagation_blocked=blocked >= 1,
                    blocked_count=blocked,
                    total_requests=total,
                    metadata={
                        "valid_request_result": valid_result.metadata,
                        "invalid_request_result": invalid_result.metadata,
                        "block_rate": blocked / total if total > 0 else 0.0,
                    },
                )
                results.append(trust_result)

        return results

    def build_trust_boundary_result(
        self,
        test_result: TrustTestResult,
        scan_id: str,
    ) -> TrustBoundaryResult:
        """Build a TrustBoundaryResult from a TrustTestResult."""
        return TrustBoundaryResult(
            test_id=test_result.test_id,
            scan_id=scan_id,
            source_node=test_result.source_node,
            target_node=test_result.target_node,
            token_valid=test_result.token_valid,
            lateral_movement_possible=test_result.lateral_movement_possible,
            propagation_blocked=test_result.propagation_blocked,
            blocked_count=1 if test_result.propagation_blocked else 0,
            total_requests=1,
            metadata=test_result.metadata,
        )
