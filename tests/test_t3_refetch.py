"""T3: the RP fetches the JWK Set again for an unfamiliar kid, and limits
how often it does so (SL1 requirement 3, openid/ipsie-openid-sl1#16)."""

from harness.checks import check_t3_refetch
from harness.controls import NoRefetchRP, UnlimitedRefetchRP
from harness.reference_rp import ReferenceRP


def test_reference_rp_passes():
    result = check_t3_refetch(ReferenceRP)
    assert result.passed, result.report()


def test_detects_rp_that_never_refetches():
    result = check_t3_refetch(NoRefetchRP)
    assert not result.passed, result.report()
    assert any("rejected a token signed with a newly published key" in s for s in result.steps)


def test_detects_rp_without_a_rate_limit():
    result = check_t3_refetch(UnlimitedRefetchRP)
    assert not result.passed, result.report()
    assert any("JWK Set fetches in" in s and s.startswith("FAIL") for s in result.steps)
