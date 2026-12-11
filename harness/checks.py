"""The T2, T3 and T4 checks.

Each check takes a factory for the implementation under test and returns
a CheckResult listing every step, so the same checks can run against the
reference implementations, the non-conforming controls, or an adapter for
a real RP or OP.

  make_rp(issuer, client_id, clock, accepted_algs) -> object with validate(id_token)
  make_op(clock) -> MockOP (or a subclass that drives a real OP)
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

import jwt

from .clock import FakeClock
from .keys import generate
from .mock_op import MockOP
from .reference_rp import MAX_CACHE_SECONDS, MIN_REFETCH_SECONDS, ReferenceRP

RPFactory = Callable[..., Any]
OPFactory = Callable[[FakeClock], MockOP]


@dataclass
class CheckResult:
    test: str
    passed: bool = True
    steps: list[str] = field(default_factory=list)

    def ok(self, text: str) -> None:
        self.steps.append(f"PASS  {text}")

    def fail(self, text: str) -> None:
        self.passed = False
        self.steps.append(f"FAIL  {text}")

    def note(self, text: str) -> None:
        self.steps.append(f"      {text}")

    def report(self) -> str:
        verdict = "PASS" if self.passed else "FAIL"
        return "\n".join([f"{self.test}: {verdict}", *("  " + s for s in self.steps)])


def _alg_of(token: str) -> str:
    return jwt.get_unverified_header(token)["alg"]


# T2: cache bound (requirement 2)

def check_t2_cache_bound(make_rp: RPFactory = ReferenceRP,
                         max_cache_seconds: float = MAX_CACHE_SECONDS) -> CheckResult:
    """A key withdrawn from the JWK Set must stop being accepted once the
    maximum cache period has passed, whatever the OP's cache headers said.

    Run twice: with an explicit max-age of seven days, and with no
    explicit freshness at all."""
    result = CheckResult("T2 cache bound (requirement 2)")
    scenarios = [
        ("Cache-Control: max-age=604800 (7 days)", "public, max-age=604800"),
        ("no Cache-Control header", None),
    ]
    for label, cache_control in scenarios:
        clock = FakeClock()
        op = MockOP(clock).start()
        try:
            old, new = generate("ES256", "t2-old"), generate("ES256", "t2-new")
            op.add_key(old)
            op.add_key(new)
            op.cache_control = cache_control
            client = op.register("t2-client", "ES256")
            rp = make_rp(op.issuer, client.client_id, clock, accepted_algs=["ES256"])

            first = rp.validate(op.issue_id_token(client.client_id, kid=old.kid))
            if not first.accepted:
                result.fail(f"[{label}] setup: RP rejected a token signed with a published key ({first.reason})")
                continue
            op.withdraw(old.kid)
            clock.advance(max_cache_seconds + 1)
            fetches_before = len(op.jwks_fetches)
            after = rp.validate(op.issue_id_token(client.client_id, kid=old.kid))
            refetched = len(op.jwks_fetches) > fetches_before
            if after.accepted:
                result.fail(f"[{label}] RP still accepted the withdrawn key {max_cache_seconds + 1:.0f}s after fetching the JWK Set")
            else:
                result.ok(f"[{label}] RP rejected the withdrawn key after the maximum cache period "
                          f"({'re-fetched the JWK Set' if refetched else 'no re-fetch seen'}: {after.reason})")
            still_valid = rp.validate(op.issue_id_token(client.client_id, kid=new.kid))
            if still_valid.accepted:
                result.ok(f"[{label}] RP still accepted a token signed with the key that remained published")
            else:
                result.fail(f"[{label}] RP rejected a token signed with a key that is still published ({still_valid.reason})")
        finally:
            op.stop()
    return result


# T3: re-fetch on an unknown kid, rate-limited (requirement 3)

def check_t3_refetch(make_rp: RPFactory = ReferenceRP, burst: int = 20,
                     min_refetch_seconds: float = MIN_REFETCH_SECONDS) -> CheckResult:
    """While its cached JWK Set is still fresh, the RP must fetch it again
    for a token that names a newly published kid, and accept the token. A
    burst of tokens naming kids that do not exist must not cause more than
    one fetch per rate-limit interval."""
    result = CheckResult("T3 re-fetch on unknown kid (requirement 3)")
    clock = FakeClock()
    op = MockOP(clock).start()
    try:
        op.cache_control = "public, max-age=86400"
        first = generate("ES256", "t3-first")
        op.add_key(first)
        client = op.register("t3-client", "ES256")
        rp = make_rp(op.issuer, client.client_id, clock, accepted_algs=["ES256"])
        warm = rp.validate(op.issue_id_token(client.client_id, kid=first.kid))
        if not warm.accepted:
            result.fail(f"setup: RP rejected a token signed with a published key ({warm.reason})")
            return result

        clock.advance(3600)  # well inside the one-day freshness lifetime
        added = generate("ES256", "t3-added")
        op.add_key(added)
        fetches_before = len(op.jwks_fetches)
        new_token = rp.validate(op.issue_id_token(client.client_id, kid=added.kid))
        refetched = len(op.jwks_fetches) - fetches_before
        if new_token.accepted and refetched >= 1:
            result.ok("RP fetched the JWK Set again for an unfamiliar kid and accepted the token")
        elif new_token.accepted:
            result.fail("RP accepted the new key without a fetch the mock OP could see")
        else:
            result.fail(f"RP rejected a token signed with a newly published key ({new_token.reason})")

        rogue = generate("ES256", "t3-rogue")  # never published
        op.add_key(rogue, publish=False)
        clock.advance(min_refetch_seconds + 1)
        fetches_before = len(op.jwks_fetches)
        accepted = 0
        for i in range(burst):
            token = rogue.sign(op.id_token_claims(client.client_id), kid=f"unknown-{i}")
            if rp.validate(token).accepted:
                accepted += 1
            clock.advance(0.1)
        burst_fetches = len(op.jwks_fetches) - fetches_before
        if accepted:
            result.fail(f"RP accepted {accepted} token(s) naming kids that are not in the JWK Set")
        else:
            result.ok(f"RP rejected all {burst} tokens naming unknown kids")
        window = burst * 0.1
        allowed = 1 + int(window // min_refetch_seconds)
        if burst_fetches <= allowed:
            result.ok(f"those {burst} tokens caused {burst_fetches} JWK Set fetch(es) in {window:.0f}s (limit {allowed})")
        else:
            result.fail(f"those {burst} tokens caused {burst_fetches} JWK Set fetches in {window:.0f}s (limit {allowed})")
    finally:
        op.stop()
    return result


# T4: algorithm change without re-onboarding (requirement 4)

def _request(method: str, url: str, token: str, body: Any = None) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, None


def check_t4_alg_change(make_op: OPFactory = MockOP, from_alg: str = "ES256",
                        to_alg: str = "PS256") -> CheckResult:
    """The OP must let an RP change its ID Token signing algorithm without
    re-registering, by administrative configuration or by an RFC 7592
    client configuration update. The OP passes if at least one route works;
    an RFC 7592 endpoint must also refuse updates without the client's
    registration access token."""
    result = CheckResult("T4 algorithm change (requirement 4)")
    clock = FakeClock()
    op = make_op(clock).start()
    routes: dict[str, bool] = {}
    try:
        op.add_key(generate(from_alg, f"t4-{from_alg.lower()}"))
        op.add_key(generate(to_alg, f"t4-{to_alg.lower()}"))

        # Route A: administrative configuration
        admin = op.register("t4-admin", from_alg)
        before = _alg_of(op.issue_id_token(admin.client_id))
        try:
            op.admin_set_alg(admin.client_id, to_alg)
            after = _alg_of(op.issue_id_token(admin.client_id))
            routes["administrative configuration"] = after == to_alg
            (result.ok if after == to_alg else result.note)(
                f"administrative configuration: ID Token alg {before} -> {after}")
        except Exception as error:  # an OP may not offer this route
            routes["administrative configuration"] = False
            result.note(f"administrative configuration not available ({error})")

        # Route B: RFC 7592 client configuration endpoint
        client = op.register("t4-7592", from_alg)
        uri = op.registration_client_uri(client.client_id)
        status, metadata = _request("GET", uri, client.registration_access_token)
        if status == 200 and isinstance(metadata, dict):
            update = {k: v for k, v in metadata.items() if k != "registration_client_uri"}
            update["id_token_signed_response_alg"] = to_alg
            put_status, _ = _request("PUT", uri, client.registration_access_token, update)
            after = _alg_of(op.issue_id_token(client.client_id))
            routes["RFC 7592"] = put_status == 200 and after == to_alg
            (result.ok if routes["RFC 7592"] else result.note)(
                f"RFC 7592 update: HTTP {put_status}, ID Token alg {from_alg} -> {after}")
            forged_status, _ = _request("PUT", uri, "not-the-registration-access-token",
                                        {**update, "id_token_signed_response_alg": from_alg})
            if forged_status == 401:
                result.ok("RFC 7592 endpoint refused an update without the registration access token (401)")
            else:
                result.fail(f"RFC 7592 endpoint answered HTTP {forged_status} to an update without the registration access token")
        else:
            routes["RFC 7592"] = False
            result.note(f"RFC 7592 client configuration endpoint not available (HTTP {status})")

        working = [name for name, works in routes.items() if works]
        if working:
            result.ok(f"algorithm changed without re-registering via: {', '.join(working)}")
            # The new token must validate for an RP that now accepts only the new algorithm.
            changed = admin if routes.get("administrative configuration") else client
            rp = ReferenceRP(op.issuer, changed.client_id, clock, accepted_algs=[to_alg])
            check = rp.validate(op.issue_id_token(changed.client_id))
            (result.ok if check.accepted else result.fail)(
                f"an RP configured for {to_alg} only {'accepted' if check.accepted else 'rejected'} the next ID Token ({check.reason})")
        else:
            result.fail("neither route changed the algorithm the OP signs with")
    finally:
        op.stop()
    return result
