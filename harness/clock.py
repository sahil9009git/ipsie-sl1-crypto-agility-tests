"""A clock the tests can move forward.

The cache-bound test (T2) needs to observe an RP more than 24 hours after
it fetched a JWK Set. Rather than wait, the mock OP and the RP under test
share a clock that the test advances.
"""


class FakeClock:
    """Seconds since the epoch, advanced only by the test."""

    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self._now = float(start)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("the clock only moves forward")
        self._now += seconds
