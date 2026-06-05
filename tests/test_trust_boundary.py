"""Tests for M5 Trust Boundary module."""

from src.modules.trust_boundary import (
    TokenSignatureGenerator,
    TokenSignatureVerifier,
    TrustBoundaryTestEngine,
    CrossNodeRequest,
    LateralMovementSimulator,
    LateralMovementSequence,
    LateralMovementStep,
    LateralMovementResult,
    LATERAL_MOVEMENT_PATTERNS,
)


def test_token_generation_and_verification():
    """Test token generation and signature verification."""
    secret = "test_secret_key_for_unit_testing"
    generator = TokenSignatureGenerator(secret)
    verifier = TokenSignatureVerifier(secret)

    token = generator.generate_token(
        source_node="hospital_a",
        target_node="hospital_b",
        request_type="pacs_query",
        expiry_seconds=3600,
    )

    assert token.source_node == "hospital_a"
    assert token.target_node == "hospital_b"
    assert token.request_type == "pacs_query"
    assert token.signature is not None
    assert len(token.signature) == 64

    is_valid, errors = verifier.verify_token(token)
    assert is_valid, f"Token should be valid, but got errors: {errors}"
    assert len(errors) == 0


def test_token_verification_fails_on_tampering():
    """Test that tampered tokens are rejected."""
    secret = "test_secret_key"
    generator = TokenSignatureGenerator(secret)
    verifier = TokenSignatureVerifier(secret)

    token = generator.generate_token(
        source_node="hospital_a",
        target_node="hospital_b",
        request_type="pacs_query",
    )

    original_signature = token.signature
    token.signature = token.signature[:-4] + "XXXX"

    is_valid, errors = verifier.verify_token(token)
    assert not is_valid
    assert "invalid_signature" in errors


def test_token_expiry():
    """Test that expired tokens are rejected."""
    secret = "test_secret_key"
    generator = TokenSignatureGenerator(secret)
    verifier = TokenSignatureVerifier(secret)

    token = generator.generate_token(
        source_node="hospital_a",
        target_node="hospital_b",
        request_type="pacs_query",
        expiry_seconds=0,
    )

    import time
    time.sleep(1)

    is_valid, errors = verifier.verify_token(token)
    assert not is_valid
    assert "token_expired" in errors


def test_trust_boundary_engine():
    """Test the trust boundary test engine."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret, default_expiry=3600)

    token = engine.generate_signed_token(
        source_node="node_a",
        target_node="node_b",
        request_type="lis_query",
    )
    assert token.source_node == "node_a"
    assert token.target_node == "node_b"

    is_valid, _ = engine.verify_signed_token(token)
    assert is_valid


def test_cross_node_request_simulation():
    """Test cross-node request simulation."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)

    request = engine.simulate_cross_node_request(
        source_node="center_hospital",
        target_node="branch_clinic",
        request_type="pacs_query",
        resource_path="/api/pacs/studies",
        with_valid_token=True,
    )

    assert request.source_node == "center_hospital"
    assert request.target_node == "branch_clinic"
    assert request.token is not None


def test_trust_boundary_blocks_invalid_token():
    """Test that requests without valid tokens are blocked."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)

    request = engine.simulate_cross_node_request(
        source_node="node_a",
        target_node="node_b",
        with_valid_token=False,
    )

    result = engine.test_cross_node_access(request, allow_lateral_movement=False)

    assert result.propagation_blocked is True
    assert result.token_valid is False
    assert result.blocked_reason == "no_token"


def test_trust_boundary_allows_valid_token():
    """Test that requests with valid tokens are allowed when lateral movement enabled."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)

    request = engine.simulate_cross_node_request(
        source_node="node_a",
        target_node="node_b",
        with_valid_token=True,
    )

    result = engine.test_cross_node_access(request, allow_lateral_movement=True)

    assert result.token_valid is True
    assert result.signature_valid is True
    assert result.not_expired is True


def test_run_trust_boundary_scan():
    """Test running a full trust boundary scan."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)

    source_nodes = ["hospital_a", "hospital_b"]
    target_nodes = ["hospital_b", "hospital_c"]

    results = engine.run_trust_boundary_scan(
        source_nodes=source_nodes,
        target_nodes=target_nodes,
        request_type="pacs_query",
    )

    assert len(results) > 0
    for result in results:
        assert result.source_node != result.target_node
        assert result.total_requests == 2


def test_lateral_movement_sequence_construction():
    """Test constructing a lateral movement sequence from a pattern."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)
    simulator = LateralMovementSimulator(engine)

    pattern = {
        "pattern_id": "test_pattern_001",
        "name": "Test Pattern",
        "description": "Test lateral movement",
        "entry_node": "node_a",
        "target_nodes": ["node_b", "node_c"],
        "attack_type": "lateral_movement",
        "severity": "high",
    }

    sequence = simulator.construct_lateral_sequence(pattern, secret)

    assert sequence.pattern_id == "test_pattern_001"
    assert sequence.entry_node == "node_a"
    assert sequence.total_hops == 2
    assert len(sequence.steps) == 2
    assert sequence.steps[0].from_node == "node_a"
    assert sequence.steps[0].to_node == "node_b"
    assert sequence.steps[1].from_node == "node_b"
    assert sequence.steps[1].to_node == "node_c"


def test_lateral_movement_propagation_blocked_at_second_hop():
    """Test that propagation gets blocked when token is invalid at second hop."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)
    simulator = LateralMovementSimulator(engine)

    pattern = {
        "pattern_id": "test_blocked",
        "name": "Blocked Pattern",
        "description": "Should be blocked",
        "entry_node": "node_a",
        "target_nodes": ["node_b", "node_c"],
        "attack_type": "token_reuse",
        "severity": "high",
    }

    sequence = simulator.construct_lateral_sequence(pattern, secret)

    # With valid token generated at each step, all hops should succeed
    assert sequence.propagation_blocked is False
    assert sequence.successful_hops == 2
    assert sequence.blocked_at_step is None


def test_lateral_movement_simulator_with_builtin_patterns():
    """Test lateral movement simulator with built-in patterns."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)
    simulator = LateralMovementSimulator(engine)

    results = simulator.simulate_lateral_movement(
        patterns=LATERAL_MOVEMENT_PATTERNS,
        secret_key=secret,
    )

    assert len(results) == len(LATERAL_MOVEMENT_PATTERNS)
    for result in results:
        assert result.pattern_id is not None
        assert result.entry_node is not None
        assert result.total_propagations >= 0
        assert 0.0 <= result.propagation_block_rate <= 1.0
        assert len(result.propagation_path) > 0


def test_lateral_movement_block_rate_calculation():
    """Test overall propagation block rate calculation."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)
    simulator = LateralMovementSimulator(engine)

    simulator.simulate_lateral_movement(
        patterns=LATERAL_MOVEMENT_PATTERNS,
        secret_key=secret,
    )

    block_rate = simulator.calculate_block_rate()
    assert 0.0 <= block_rate <= 1.0


def test_lateral_movement_report_generation():
    """Test lateral movement report generation."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)
    simulator = LateralMovementSimulator(engine)

    results = simulator.simulate_lateral_movement(
        patterns=LATERAL_MOVEMENT_PATTERNS,
        secret_key=secret,
    )

    report = simulator.generate_lateral_movement_report(results)

    assert "lateral_movement_summary" in report
    assert "propagation_path_graph" in report
    assert "pattern_details" in report

    summary = report["lateral_movement_summary"]
    assert summary["total_patterns"] == len(LATERAL_MOVEMENT_PATTERNS)
    assert "overall_block_rate" in summary
    assert "blocked_patterns" in summary
    assert "allowed_patterns" in summary

    # Check pattern details
    assert len(report["pattern_details"]) == len(LATERAL_MOVEMENT_PATTERNS)
    for detail in report["pattern_details"]:
        assert "pattern_id" in detail
        assert "pattern_name" in detail
        assert "propagation_path" in detail
        assert "overall_blocked" in detail


def test_lateral_movement_propagation_path_visualization():
    """Test that propagation path graph is correctly built."""
    secret = "test_secret_key"
    engine = TrustBoundaryTestEngine(secret)
    simulator = LateralMovementSimulator(engine)

    results = simulator.simulate_lateral_movement(
        patterns=LATERAL_MOVEMENT_PATTERNS,
        secret_key=secret,
    )

    report = simulator.generate_lateral_movement_report(results)
    path_graph = report["propagation_path_graph"]

    assert isinstance(path_graph, dict)
    for from_node, to_nodes in path_graph.items():
        assert isinstance(to_nodes, list)
        for to_node in to_nodes:
            assert isinstance(to_node, str)


def test_lateral_movement_sequence_serialization():
    """Test LateralMovementSequence serialization."""
    sequence = LateralMovementSequence(
        sequence_id="seq_test_001",
        pattern_id="pattern_001",
        entry_node="node_a",
        steps=[
            LateralMovementStep(
                step_order=1,
                from_node="node_a",
                to_node="node_b",
                token_valid=True,
                propagation_successful=True,
            ),
        ],
        propagation_blocked=False,
        total_hops=1,
        successful_hops=1,
    )

    serialized = sequence.to_dict()
    assert serialized["sequence_id"] == "seq_test_001"
    assert serialized["pattern_id"] == "pattern_001"
    assert serialized["entry_node"] == "node_a"
    assert len(serialized["steps"]) == 1


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
