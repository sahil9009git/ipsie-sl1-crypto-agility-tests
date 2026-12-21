"""T3: the RP fetches the JWK Set again for an unfamiliar kid, and limits
how often it does so (SL1 requirement 3, openid/ipsie-openid-sl1#16), on ID
Tokens, back-channel logout tokens and RFC 9068 JWT access tokens."""

import pytest

from harness.checks import check_t3_refetch
from harness.controls import NoRediscoveryRP, NoRefetchRP, NoSignatureCheckRP, UnlimitedRefetchRP
from harness.reference_rp import ReferenceRP
from harness.token_types import TOKEN_TYPES

token_types = pytest.mark.parametrize("token_type", TOKEN_TYPES.values(), ids=TOKEN_TYPES.keys())


@token_types
def test_reference_rp_passes(token_type):
    result = check_t3_refetch(ReferenceRP, token_type=token_type)
    assert result.passed, result.report()


@token_types
def test_detects_rp_that_never_refetches(token_type):
    result = check_t3_refetch(NoRefetchRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "signed with a newly published key" in s for s in result.steps), result.report()


@token_types
def test_detects_rp_without_a_rate_limit(token_type):
    result = check_t3_refetch(UnlimitedRefetchRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "JWK Set fetches in" in s for s in result.steps), result.report()
    assert any(s.startswith("FAIL") and "metadata fetches in" in s for s in result.steps), result.report()


@token_types
def test_detects_rp_that_does_not_follow_a_moved_jwks_uri(token_type):
    """An RP that re-fetches only the jwks_uri it cached keeps reading the
    old location after the OP moves its JWK Set, so it misses a key
    published only at the new one. Its other T3 steps still pass."""
    result = check_t3_refetch(NoRediscoveryRP, token_type=token_type)
    assert not result.passed, result.report()
    failures = [s for s in result.steps if s.startswith("FAIL")]
    assert len(failures) == 1 and "moved its jwks_uri" in failures[0], result.report()


@token_types
def test_reference_rp_reads_metadata_only_when_the_kid_is_still_missing(token_type):
    """Metadata comes after the JWK Set: a key published at the same
    jwks_uri is found without a metadata request, so the RP reads the
    metadata only for a moved jwks_uri or a kid that does not exist."""
    result = check_t3_refetch(ReferenceRP, token_type=token_type)
    assert result.counts["new_key_metadata_fetches"] == 0, result.report()
    assert result.counts["moved_metadata_fetches"] == 1, result.report()
    assert result.counts["burst_metadata_fetches"] == 1, result.report()


class MetadataFirstRP(ReferenceRP):
    """Retrieves the metadata before it re-fetches the JWK Set for any
    unknown kid: the other order, which the check does not fail."""

    def may_refetch_for_unknown_kid(self) -> bool:
        allowed = super().may_refetch_for_unknown_kid()
        if allowed:
            self._fetch_metadata()  # the JWK Set re-fetch then uses its jwks_uri
        return allowed

    def rediscover(self) -> bool:
        return False  # the metadata was already read before the re-fetch


@token_types
def test_new_key_metadata_count_sees_an_rp_that_reads_metadata_first(token_type):
    """The zero above is measured, not assumed: an RP that reads the
    metadata first costs one metadata request at the new-key step."""
    result = check_t3_refetch(MetadataFirstRP, token_type=token_type)
    assert result.passed, result.report()
    assert result.counts["new_key_metadata_fetches"] == 1, result.report()


@token_types
def test_detects_rp_that_does_not_check_signatures(token_type):
    """An RP that does not check signatures would accept the new key's token
    without a fetch and pass the rate limit by never fetching; the guard
    step names the real reason and the later steps are not run."""
    result = check_t3_refetch(NoSignatureCheckRP, token_type=token_type)
    assert not result.passed, result.report()
    assert any(s.startswith("FAIL") and "does not check" in s for s in result.steps), result.report()
    assert not any("without a fetch" in s for s in result.steps), result.report()
    assert not any("JWK Set fetch" in s for s in result.steps), result.report()


@token_types
def test_guard_step_passes_for_controls_that_check_signatures(token_type):
    """The re-fetch controls do check signatures, so they pass the guard and
    fail at the re-fetch or rate limit step, as before."""
    for control in (NoRefetchRP, UnlimitedRefetchRP):
        result = check_t3_refetch(control, token_type=token_type)
        assert any(s.startswith("PASS") and "unpublished key" in s for s in result.steps), result.report()


def test_adapter_without_token_type_still_runs_on_id_tokens():
    def legacy_factory(issuer, client_id, clock, accepted_algs):
        return ReferenceRP(issuer, client_id, clock, accepted_algs=accepted_algs)
    assert check_t3_refetch(legacy_factory).passed
