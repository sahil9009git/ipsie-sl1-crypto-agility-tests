"""A Relying Party that follows the proposed SL1 crypto agility requirements.

It is the reference the tests are checked against, and a template for
adapters that wrap a real RP or JWT library.

Requirements it implements (openid/ipsie-openid-sl1#16):

1. Ignore keys in the JWK Set whose kty, crv or alg it does not recognize,
   and never reject the whole set because of them.
2. Never use a cached JWK Set or discovery document more than 24 hours
   after retrieving it, and assign no heuristic freshness: a response
   without explicit freshness is re-validated, at most once per
   MIN_REFETCH_SECONDS.
3. Retrieve the JWK Set again when an ID Token names a kid that is not in
   the cached copy (OpenID Connect Core, Section 10.1.1), at most once per
   MIN_REFETCH_SECONDS.
5. Accept only the algorithms in its configuration, which can be changed
   without a code change (set_accepted_algs).
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Iterable

import jwt

MAX_CACHE_SECONDS = 24 * 3600
MIN_REFETCH_SECONDS = 60


@dataclass
class Result:
    accepted: bool
    reason: str = ""


def http_get(url: str) -> tuple[int, dict[str, str], Any]:
    with urllib.request.urlopen(url, timeout=5) as response:
        headers = {k.lower(): v for k, v in response.headers.items()}
        return response.status, headers, json.loads(response.read() or b"null")


def explicit_freshness(headers: dict[str, str]) -> float:
    """Freshness lifetime from Cache-Control max-age, or 0 when the
    response gives none (no heuristic freshness, RFC 9111 Section 4.2.2)."""
    directives = [d.strip().lower() for d in headers.get("cache-control", "").split(",") if d.strip()]
    if "no-store" in directives or "no-cache" in directives:
        return 0.0
    for directive in directives:
        if directive.startswith("max-age="):
            try:
                return max(0.0, float(directive.split("=", 1)[1]))
            except ValueError:
                return 0.0
    return 0.0


class ReferenceRP:
    max_cache_seconds = MAX_CACHE_SECONDS
    min_refetch_seconds = MIN_REFETCH_SECONDS

    def __init__(self, issuer: str, client_id: str, clock: Callable[[], float],
                 accepted_algs: Iterable[str] = ("ES256",)) -> None:
        self.issuer = issuer
        self.client_id = client_id
        self.clock = clock
        self.accepted_algs = set(accepted_algs)
        self._jwks_uri: str | None = None
        self._discovery_fetched_at: float | None = None
        self._keys: dict[str, tuple[jwt.PyJWK, str | None]] = {}
        self._fetched_at: float | None = None
        self._fresh_until = 0.0
        self._last_fetch = float("-inf")

    # Configuration (requirement 5)

    def set_accepted_algs(self, algs: Iterable[str]) -> None:
        self.accepted_algs = set(algs)

    def alg_allowed(self, alg: str | None) -> bool:
        return alg in self.accepted_algs

    # Key parsing (requirement 1), overridable by test controls

    def parse_keys(self, jwks: Any) -> dict[str, tuple[jwt.PyJWK, str | None]]:
        keys: dict[str, tuple[jwt.PyJWK, str | None]] = {}
        for jwk in (jwks or {}).get("keys", []):
            try:
                parsed = jwt.PyJWK(jwk)  # raises for key types it does not know
            except Exception:
                continue  # requirement 1: ignore the key, keep the set
            if "kid" in jwk:
                keys[jwk["kid"]] = (parsed, jwk.get("alg"))
        return keys

    # Caching policy, overridable by test controls

    def lifetime(self, headers: dict[str, str]) -> float:
        return min(explicit_freshness(headers), self.max_cache_seconds)

    def may_refetch_for_unknown_kid(self) -> bool:
        return self.clock() - self._last_fetch >= self.min_refetch_seconds

    # Fetching

    def _refresh(self) -> None:
        now = self.clock()
        if self._jwks_uri is None or now - (self._discovery_fetched_at or now) >= self.max_cache_seconds:
            _, _, discovery = http_get(f"{self.issuer}/.well-known/openid-configuration")
            self._jwks_uri = discovery["jwks_uri"]
            self._discovery_fetched_at = now
        _, headers, body = http_get(self._jwks_uri)
        self._keys = self.parse_keys(body)
        self._fetched_at = now
        self._last_fetch = now
        self._fresh_until = now + self.lifetime(headers)

    def _ensure_current(self) -> None:
        now = self.clock()
        if self._fetched_at is None or now - self._fetched_at >= self.max_cache_seconds:
            self._refresh()
        elif now >= self._fresh_until and now - self._last_fetch >= self.min_refetch_seconds:
            self._refresh()

    # Validation

    def validate(self, id_token: str) -> Result:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as error:
            return Result(False, f"malformed token: {error}")
        alg, kid = header.get("alg"), header.get("kid")
        if not self.alg_allowed(alg):
            return Result(False, f"alg {alg} is not in the RP's configuration")
        self._ensure_current()
        entry = self._keys.get(kid)
        if entry is None and self.may_refetch_for_unknown_kid():
            self._refresh()
            entry = self._keys.get(kid)
        if entry is None:
            return Result(False, f"kid {kid} is not in the JWK Set")
        key, key_alg = entry
        if key_alg and key_alg != alg:
            return Result(False, f"key {kid} is for {key_alg}, token uses {alg}")
        try:
            claims = jwt.decode(
                id_token, key.key, algorithms=[alg], audience=self.client_id,
                issuer=self.issuer,
                options={"verify_exp": False, "verify_iat": False, "verify_nbf": False},
            )
        except jwt.PyJWTError as error:
            return Result(False, f"signature or claims invalid: {error}")
        if claims.get("exp", 0) <= self.clock():
            return Result(False, "token expired")
        return Result(True, f"signed by {kid} ({alg})")
