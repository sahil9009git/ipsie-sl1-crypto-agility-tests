"""Non-conforming implementations, used to show that each test fails when
it should. Each one breaks exactly one requirement and is otherwise the
reference implementation.
"""

from __future__ import annotations

from typing import Any

import jwt

from .keys import SUPPORTED_ALGS
from .mock_op import MockOP
from .reference_rp import ReferenceRP, Result, explicit_freshness

SEVEN_DAYS = 7 * 24 * 3600


class RejectsWholeSetRP(ReferenceRP):
    """Breaks requirement 1: rejects the whole JWK Set when any key in it
    has a kty or alg it does not support, so one new key type locks out
    every key it could have used. In the December 2026 library survey on
    the IPSIE list, python-jose's jwt.decode with a JWK Set behaved this
    way."""

    def parse_keys(self, jwks: Any):
        keys = super().parse_keys(jwks)
        listed = [jwk for jwk in (jwks or {}).get("keys", []) if "kid" in jwk]
        return keys if len(keys) == len(listed) else {}


class NoSignatureCheckRP(ReferenceRP):
    """Checks the ID Token's alg header, issuer, audience and expiry, but
    not its signature. OpenID Connect Core, Section 3.1.3.7, step 6 allows
    this for an ID Token received directly from the token endpoint over
    TLS, and some client libraries do it by default. Such an RP never uses
    the JWK Set for ID Tokens, so T1 and T5 cannot say anything about its
    key handling; the signature steps in T1 and T5 detect it."""

    def validate(self, id_token: str) -> Result:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as error:
            return Result(False, f"malformed token: {error}")
        if not self.alg_allowed(header.get("alg")):
            return Result(False, f"alg {header.get('alg')} is not in the RP's configuration")
        claims = jwt.decode(id_token, options={"verify_signature": False})
        if claims.get("iss") != self.issuer or claims.get("aud") != self.client_id:
            return Result(False, "wrong issuer or audience")
        if claims.get("exp", 0) <= self.clock():
            return Result(False, "token expired")
        return Result(True, "signature not checked (Core 3.1.3.7 step 6)")


class AcceptsAnyVerifiableAlgRP(ReferenceRP):
    """Breaks requirement 5: accepts a token in any algorithm that a key in
    the JWK Set can verify, instead of only the algorithms in its
    configuration. While an old key stays published during a rollover
    (Core, Section 10.1.1), tokens signed with the old algorithm still
    pass."""

    def alg_allowed(self, alg: str | None) -> bool:
        return alg in SUPPORTED_ALGS


class HardcodedAlgRP(ReferenceRP):
    """Breaks requirement 5: its accepted algorithm is fixed in code, so
    changing the configuration has no effect and the RP cannot move to a
    new algorithm without a code change."""

    def set_accepted_algs(self, algs) -> None:
        return None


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
