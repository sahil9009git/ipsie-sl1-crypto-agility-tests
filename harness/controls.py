"""Non-conforming implementations, used to show that each test fails when
it should. Each one breaks exactly one requirement and is otherwise the
reference implementation.
"""

from __future__ import annotations

from typing import Any

from .mock_op import MockOP
from .reference_rp import ReferenceRP, explicit_freshness

SEVEN_DAYS = 7 * 24 * 3600


class TrustsCacheHeadersRP(ReferenceRP):
    """Breaks requirement 2: keeps a JWK Set for as long as the OP's
    max-age says, with no 24-hour bound, and assigns a heuristic lifetime
    of seven days when the response gives none."""

    max_cache_seconds = float("inf")

    def lifetime(self, headers: dict[str, str]) -> float:
        if "cache-control" not in headers:
            return SEVEN_DAYS
        return explicit_freshness(headers)


class NoRefetchRP(ReferenceRP):
    """Breaks requirement 3: never goes back to the OP for an unknown kid,
    so a newly published key is ignored until the cache expires."""

    def may_refetch_for_unknown_kid(self) -> bool:
        return False


class UnlimitedRefetchRP(ReferenceRP):
    """Breaks the rate limit in requirement 3: fetches the JWK Set for every
    unknown kid, so forged tokens can drive unbounded traffic to the OP."""

    min_refetch_seconds = 0


class FixedAlgOP(MockOP):
    """Breaks requirement 4: accepts an algorithm change by either route,
    reports success, and keeps signing with the original algorithm."""

    def admin_set_alg(self, client_id: str, alg: str) -> None:
        return None

    def _client_configuration(self, method: str, client_id: str, headers: Any, raw: bytes | None):
        client = self.clients.get(client_id)
        kept = client.id_token_signed_response_alg if client else None
        status, body, out_headers = super()._client_configuration(method, client_id, headers, raw)
        if client is not None and kept is not None:
            # The response already echoes the requested algorithm; quietly undo the change.
            client.id_token_signed_response_alg = kept
        return status, body, out_headers


class AdminOnlyOP(MockOP):
    """Conforms to requirement 4 through administrative configuration only,
    with no RFC 7592 endpoint. Requirement 4 accepts either route."""

    def _client_configuration(self, method: str, client_id: str, headers: Any, raw: bytes | None):
        return 404, {"error": "not_found"}, {}
