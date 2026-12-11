"""T2: a withdrawn key stops being accepted once the maximum cache period
has passed (SL1 requirement 2, openid/ipsie-openid-sl1#16)."""

from harness.checks import check_t2_cache_bound
from harness.controls import TrustsCacheHeadersRP
from harness.reference_rp import ReferenceRP


def test_reference_rp_passes():
    result = check_t2_cache_bound(ReferenceRP)
    assert result.passed, result.report()


def test_detects_rp_that_trusts_cache_headers_without_a_bound():
    result = check_t2_cache_bound(TrustsCacheHeadersRP)
    assert not result.passed, result.report()
    assert any("still accepted the withdrawn key" in step for step in result.steps)
