"""T4: the OP lets an RP change its ID Token signing algorithm without
re-registering (SL1 requirement 4, openid/ipsie-openid-sl1#16)."""

from harness.checks import check_t4_alg_change
from harness.controls import AdminOnlyOP, FixedAlgOP
from harness.mock_op import MockOP


def test_reference_op_passes_by_both_routes():
    result = check_t4_alg_change(MockOP)
    assert result.passed, result.report()
    assert any("administrative configuration, RFC 7592" in s for s in result.steps)


def test_op_with_administrative_route_only_passes():
    result = check_t4_alg_change(AdminOnlyOP)
    assert result.passed, result.report()


def test_detects_op_that_ignores_the_change():
    result = check_t4_alg_change(FixedAlgOP)
    assert not result.passed, result.report()


def test_other_algorithm_pairs():
    for from_alg, to_alg in [("ES256", "EdDSA"), ("PS256", "ES256")]:
        result = check_t4_alg_change(MockOP, from_alg=from_alg, to_alg=to_alg)
        assert result.passed, result.report()
