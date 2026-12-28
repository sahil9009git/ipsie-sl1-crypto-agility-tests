"""T1, malformed key: one malformed key in the JWK Set does not stop the RP
from using the other keys (RFC 7517, Section 5; draft-campbell-accept-jwks-00,
Section 4, item 3)."""

import pytest

from harness.checks import check_t1_malformed_key, check_t1_unknown_key_type
from harness.controls import NoSignatureCheckRP, RejectsMalformedSetRP, RejectsWholeSetRP
from harness.keys import generate, malformed_keys, ml_dsa_44_key
from harness.reference_rp import ReferenceRP
from harness.token_types import TOKEN_TYPES

token_types = pytest.mark.parametrize("token_type", TOKEN_TYPES.values(), ids=TOKEN_TYPES.keys())

MALFORMED_STEPS = [f"M.{number}" for number in range(2, 8)]


def verdicts(result):
    """{"M.1": "PASS", ...}; the not-meaningful note has no verdict."""
    return {line.split()[1]: line.split()[0] for line in result.steps if line[:4] in ("PASS", "FAIL")}


@token_types
def test_reference_rp_passes(token_type):
    result = check_t1_malformed_key(ReferenceRP, token_type=token_type)
    assert result.passed, result.report()
    assert list(verdicts(result)) == ["M.1", *MALFORMED_STEPS, "M.8"], result.report()


@token_types
def test_detects_rp_that_rejects_the_set_over_a_malformed_key(token_type):
    """Every malformed key is caught on its own step, and only there."""
    result = check_t1_malformed_key(RejectsMalformedSetRP, token_type=token_type)
    assert verdicts(result) == {"M.1": "PASS", **{step: "FAIL" for step in MALFORMED_STEPS}}, result.report()


def test_unknown_key_type_check_does_not_detect_it():
    """The gap this check closes: the same RP passes the unknown key type check."""
    result = check_t1_unknown_key_type(RejectsMalformedSetRP)
    assert result.passed, result.report()


def test_detects_rp_that_rejects_the_whole_set():
    result = check_t1_malformed_key(RejectsWholeSetRP)
    assert verdicts(result) == {"M.1": "PASS", **{step: "FAIL" for step in MALFORMED_STEPS}}, result.report()


@token_types
def test_detects_rp_that_does_not_check_signatures(token_type):
    result = check_t1_malformed_key(NoSignatureCheckRP, token_type=token_type)
    assert verdicts(result)["M.8"] == "FAIL", result.report()


def test_each_key_has_one_defect():
    """The well-formed originals are not malformed; every altered key is."""
    rp = RejectsMalformedSetRP("https://op.example", "client", lambda: 0.0)
    assert not rp.is_malformed(ml_dsa_44_key("k").public_jwk())
    assert not rp.is_malformed(generate("ES256", "k").public_jwk())
    keys = malformed_keys("k")
    assert len(keys) == len(MALFORMED_STEPS)
    for label, key in keys:
        assert rp.is_malformed(key.public_jwk()), label
