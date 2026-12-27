"""Print a step-by-step report for T1 to T5 against the reference
implementations and the non-conforming controls.

    python -m harness.report
"""

from .checks import (check_t1_malformed_key, check_t1_unknown_key_type, check_t2_cache_bound,
                     check_t3_refetch, check_t4_alg_change, check_t5_downgrade)
from .controls import (AcceptsAnyVerifiableAlgRP, AdminOnlyOP, FixedAlgOP, HardcodedAlgRP,
                       NoRediscoveryRP, NoRefetchRP, NoSignatureCheckRP, RejectsMalformedSetRP,
                       RejectsWholeSetRP, TrustsCacheHeadersRP, UnlimitedRefetchRP)
from .mock_op import MockOP
from .reference_rp import ReferenceRP
from .token_types import ACCESS_TOKEN, LOGOUT_TOKEN

RUNS = [
    ("Reference RP", lambda: check_t1_unknown_key_type(ReferenceRP)),
    ("RP that rejects the whole JWK Set over one key", lambda: check_t1_unknown_key_type(RejectsWholeSetRP)),
    ("RP that does not check ID Token signatures", lambda: check_t1_unknown_key_type(NoSignatureCheckRP)),
    ("Reference RP", lambda: check_t1_malformed_key(ReferenceRP)),
    ("RP that rejects the JWK Set over one malformed key", lambda: check_t1_unknown_key_type(RejectsMalformedSetRP)),
    ("RP that rejects the JWK Set over one malformed key", lambda: check_t1_malformed_key(RejectsMalformedSetRP)),
    ("Reference RP", lambda: check_t2_cache_bound(ReferenceRP)),
    ("RP that trusts cache headers without a bound", lambda: check_t2_cache_bound(TrustsCacheHeadersRP)),
    ("Reference RP", lambda: check_t3_refetch(ReferenceRP)),
    ("RP that never re-fetches", lambda: check_t3_refetch(NoRefetchRP)),
    ("RP without a re-fetch rate limit", lambda: check_t3_refetch(UnlimitedRefetchRP)),
    ("RP that does not follow a moved jwks_uri", lambda: check_t3_refetch(NoRediscoveryRP)),
    ("RP that does not check ID Token signatures", lambda: check_t3_refetch(NoSignatureCheckRP)),
    ("Reference OP", lambda: check_t4_alg_change(MockOP)),
    ("OP with administrative route only", lambda: check_t4_alg_change(AdminOnlyOP)),
    ("OP that ignores the change", lambda: check_t4_alg_change(FixedAlgOP)),
    ("Reference RP", lambda: check_t5_downgrade(ReferenceRP)),
    ("RP that accepts any algorithm its JWK Set can verify", lambda: check_t5_downgrade(AcceptsAnyVerifiableAlgRP)),
    ("RP with its algorithm fixed in code", lambda: check_t5_downgrade(HardcodedAlgRP)),
    ("RP that does not check ID Token signatures", lambda: check_t5_downgrade(NoSignatureCheckRP)),
]

# T1, T2, T3 and T5 again on tokens whose signatures every RP must check
# (back-channel logout tokens and RFC 9068 JWT access tokens). T4 tests the
# OP, not the RP, so it does not depend on the token type.
for token_type in (LOGOUT_TOKEN, ACCESS_TOKEN):
    t = token_type.label
    RUNS += [
        ("Reference RP", lambda t=token_type: check_t1_unknown_key_type(ReferenceRP, token_type=t)),
        ("RP that rejects the whole JWK Set over one key",
         lambda t=token_type: check_t1_unknown_key_type(RejectsWholeSetRP, token_type=t)),
        (f"RP that does not check {t} signatures",
         lambda t=token_type: check_t1_unknown_key_type(NoSignatureCheckRP, token_type=t)),
        ("Reference RP", lambda t=token_type: check_t1_malformed_key(ReferenceRP, token_type=t)),
        ("RP that rejects the JWK Set over one malformed key",
         lambda t=token_type: check_t1_malformed_key(RejectsMalformedSetRP, token_type=t)),
        ("Reference RP", lambda t=token_type: check_t2_cache_bound(ReferenceRP, token_type=t)),
        ("RP that trusts cache headers without a bound",
         lambda t=token_type: check_t2_cache_bound(TrustsCacheHeadersRP, token_type=t)),
        ("Reference RP", lambda t=token_type: check_t3_refetch(ReferenceRP, token_type=t)),
        ("RP that never re-fetches", lambda t=token_type: check_t3_refetch(NoRefetchRP, token_type=t)),
        ("RP without a re-fetch rate limit",
         lambda t=token_type: check_t3_refetch(UnlimitedRefetchRP, token_type=t)),
        ("RP that does not follow a moved jwks_uri",
         lambda t=token_type: check_t3_refetch(NoRediscoveryRP, token_type=t)),
        (f"RP that does not check {t} signatures",
         lambda t=token_type: check_t3_refetch(NoSignatureCheckRP, token_type=t)),
        ("Reference RP", lambda t=token_type: check_t5_downgrade(ReferenceRP, token_type=t)),
        ("RP that accepts any algorithm its JWK Set can verify",
         lambda t=token_type: check_t5_downgrade(AcceptsAnyVerifiableAlgRP, token_type=t)),
        ("RP with its algorithm fixed in code",
         lambda t=token_type: check_t5_downgrade(HardcodedAlgRP, token_type=t)),
        (f"RP that does not check {t} signatures",
         lambda t=token_type: check_t5_downgrade(NoSignatureCheckRP, token_type=t)),
    ]


def main() -> None:
    for label, run in RUNS:
        print(f"== {label}")
        print(run().report())
        print()


if __name__ == "__main__":
    main()
