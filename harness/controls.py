"""Non-conforming implementations, used to show that each test fails when
it should. Each one breaks exactly one requirement and is otherwise the
reference implementation.
"""

from __future__ import annotations

import base64
from typing import Any

import jwt

from .keys import SUPPORTED_ALGS
from .mock_op import MockOP
from .reference_rp import ReferenceRP, Result, explicit_freshness
from .token_types import ID_TOKEN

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


class RejectsMalformedSetRP(ReferenceRP):
    """Meets requirement 1 but not RFC 7517, Section 5: skips a key whose
    kty, crv or alg it does not recognize, but rejects the whole JWK Set when
    a key it does recognize is malformed. It passes check_t1_unknown_key_type
    and fails check_t1_malformed_key. In a December 2026 run of current
    releases, go-oidc, jwcrypto, Nimbus JOSE+JWT and Microsoft.IdentityModel
    each behaved this way for at least one of the defects tested."""

    ML_DSA_PUBLIC_KEY_BYTES = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}  # FIPS 204
    CURVES = ("P-256", "P-384", "P-521", "Ed25519")

    def is_malformed(self, jwk: dict[str, Any]) -> bool:
        kty, alg = jwk.get("kty"), jwk.get("alg")
        if kty == "AKP":
            if alg is None:
                return True  # RFC 9964 requires alg on an AKP key
            size = self.ML_DSA_PUBLIC_KEY_BYTES.get(alg)
            pub = jwk.get("pub", "")
            return size is not None and len(base64.urlsafe_b64decode(pub + "=" * (-len(pub) % 4))) != size
        if kty not in ("EC", "RSA", "OKP") or jwk.get("crv", "P-256") not in self.CURVES:
            return False
        try:
            jwt.PyJWK({name: value for name, value in jwk.items() if name != "alg"})
        except Exception:
            return True
        return False

    def parse_keys(self, jwks: Any):
        if any(self.is_malformed(jwk) for jwk in (jwks or {}).get("keys", [])):
            return {}
        return super().parse_keys(jwks)


class NoSignatureCheckRP(ReferenceRP):
    """Checks the ID Token's alg header, issuer, audience and expiry, but
    not its signature. OpenID Connect Core, Section 3.1.3.7, step 6 allows
    this for an ID Token received directly from the token endpoint over
    TLS, and some client libraries do it by default. Such an RP never uses
    the JWK Set for ID Tokens, so T1 and T5 cannot say anything about its
    key handling; the signature steps in T1 and T5 detect it.

    For logout tokens (Back-Channel Logout 1.0, Section 2.6) and JWT access
    tokens (RFC 9068, Section 4) there is no such exception, so this
    control is simply non-conforming there; T1 and T5 still detect it."""

    def validate(self, token: str) -> Result:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as error:
            return Result(False, f"malformed token: {error}")
        typ_error = self.token_type.header_error(header)
        if typ_error:
            return Result(False, typ_error)
        if not self.alg_allowed(header.get("alg")):
            return Result(False, f"alg {header.get('alg')} is not in the RP's configuration")
        claims = jwt.decode(token, options={"verify_signature": False})
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if claims.get("iss") != self.issuer or self.audience not in audiences:
            return Result(False, "wrong issuer or audience")
        if claims.get("exp", 0) <= self.clock():
            return Result(False, "token expired")
        claim_error = self.token_type.claim_errors(claims)
        if claim_error:
            return Result(False, claim_error)
        if self.token_type is ID_TOKEN:
            return Result(True, "signature not checked (Core 3.1.3.7 step 6)")
        return Result(True, f"signature not checked, which no rule allows for {self.token_type.label}s")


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


class NoRediscoveryRP(ReferenceRP):
    """Breaks the metadata part of requirement 3: re-fetches the JWK Set
    for an unknown kid, but only from the jwks_uri it cached, so after the
    OP moves its jwks_uri it keeps reading the old location and misses a
    key published at the new one until its metadata cache expires."""

    def rediscover(self) -> bool:
        return False


class UnlimitedRefetchRP(ReferenceRP):
    """Breaks the rate limit in requirement 3: fetches the JWK Set, and then
    the metadata, for every unknown kid, so forged tokens can drive
    unbounded traffic to the OP."""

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
