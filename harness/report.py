"""Print a step-by-step report for T2-T4 against the reference
implementations and the non-conforming controls.

    python -m harness.report
"""

from .checks import check_t2_cache_bound, check_t3_refetch, check_t4_alg_change
from .controls import AdminOnlyOP, FixedAlgOP, NoRefetchRP, TrustsCacheHeadersRP, UnlimitedRefetchRP
from .mock_op import MockOP
from .reference_rp import ReferenceRP

RUNS = [
    ("Reference RP", lambda: check_t2_cache_bound(ReferenceRP)),
    ("RP that trusts cache headers without a bound", lambda: check_t2_cache_bound(TrustsCacheHeadersRP)),
    ("Reference RP", lambda: check_t3_refetch(ReferenceRP)),
    ("RP that never re-fetches", lambda: check_t3_refetch(NoRefetchRP)),
    ("RP without a re-fetch rate limit", lambda: check_t3_refetch(UnlimitedRefetchRP)),
    ("Reference OP", lambda: check_t4_alg_change(MockOP)),
    ("OP with administrative route only", lambda: check_t4_alg_change(AdminOnlyOP)),
    ("OP that ignores the change", lambda: check_t4_alg_change(FixedAlgOP)),
]


def main() -> None:
    for label, run in RUNS:
        print(f"== {label}")
        print(run().report())
        print()


if __name__ == "__main__":
    main()
