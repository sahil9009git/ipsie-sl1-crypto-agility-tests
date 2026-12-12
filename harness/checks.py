"""The T1 to T5 checks.

Each check takes a factory for the implementation under test and returns
a CheckResult listing every step, so the same checks can run against the
reference implementations, the non-conforming controls, or an adapter for
a real RP or OP.

  make_rp(issuer, client_id, clock, accepted_algs) -> object with validate(id_token)
      (T5 also calls set_accepted_algs(algs) on it)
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
from .keys import SigningKey, generate, ml_dsa_44_key, unregistered_kty_key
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


def _a(alg: str) -> str:
    """The indefinite article for an algorithm name read aloud (an ES256, a PS256)."""
    return f"{'an' if alg[:1] in 'AEFHILMNORSX' else 'a'} {alg}"


def _alg_of(token: str) -> str:
    return jwt.get_unverified_header(token)["alg"]


# T1: unknown key types in the JWK Set (requirement 1)

def _t1_login(make_rp: RPFactory, leading: list, key: SigningKey,
              signer: SigningKey) -> Any:
    """One step of T1 on a fresh OP and RP: publish the leading keys, then
    key; sign an ID Token naming key's kid with signer; return the RP's
    result."""
    clock = FakeClock()
    op = MockOP(clock).start()
    try:
        for extra in leading:
            op.add_key(extra)
        op.add_key(key)
        client = op.register("t1-client", key.alg)
        rp = make_rp(op.issuer, client.client_id, clock, accepted_algs=[key.alg])
        return rp.validate(signer.sign(op.id_token_claims(client.client_id), kid=key.kid))
    finally:
        op.stop()


def check_t1_unknown_key_type(make_rp: RPFactory = ReferenceRP) -> CheckResult:
    """A JWK Set that lists a key the RP cannot use, before the key that
    signed the ID Token, must not stop the RP from using that key. Each
    step runs on a fresh OP and RP, so no step depends on another's cache.

    1.1  ES256 key only: accepted (baseline)
    1.2  RFC 9964 ML-DSA-44 key (kty AKP) listed first: accepted
    1.3  key with an unregistered kty listed first: accepted
    1.4  as 1.2, but the token is signed by a key the OP never published:
         rejected. This shows the RP still checks signatures against the
         JWK Set; an RP that does not cannot fail 1.2 or 1.3."""
    result = CheckResult("T1 unknown key type (requirement 1)")
    key = generate("ES256", "t1-es256")
    rogue = generate("ES256", "t1-rogue")  # never published
    mldsa = ml_dsa_44_key("t1-ml-dsa-44")
    future = unregistered_kty_key("t1-future")

    accepted_with: dict[str, bool] = {}
    for step, label, leading in [
        ("1.1", "JWK Set with the ES256 key only", []),
        ("1.2", "ML-DSA-44 key (kty AKP) listed before the ES256 key", [mldsa]),
        ("1.3", f"key with kty {future.jwk['kty']} listed before the ES256 key", [future]),
    ]:
        outcome = _t1_login(make_rp, leading, key, key)
        accepted_with[step] = outcome.accepted
        if outcome.accepted:
            result.ok(f"{step} {label}: RP accepted the ES256 ID Token ({outcome.reason})")
        else:
            result.fail(f"{step} {label}: RP rejected the ES256 ID Token ({outcome.reason})")

    forged = _t1_login(make_rp, [mldsa], key, rogue)
    if forged.accepted:
        result.fail("1.4 RP accepted an ID Token naming the ES256 key but signed by an unpublished key: "
                    "it does not check ID Token signatures against the JWK Set, so 1.2 and 1.3 "
                    "say nothing about its key handling")
    elif not accepted_with["1.2"]:
        result.note(f"1.4 RP rejected an ID Token signed by an unpublished key ({forged.reason}); "
                    "not meaningful, since it already rejected the JWK Set in 1.2")
    else:
        result.ok(f"1.4 RP rejected an ID Token signed by an unpublished key ({forged.reason})")
    return result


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


# T5: no downgrade while the old key is still published (requirement 5)

def check_t5_downgrade(make_rp: RPFactory = ReferenceRP, from_alg: str = "ES256",
                       to_alg: str = "PS256",
                       max_cache_seconds: float = MAX_CACHE_SECONDS) -> CheckResult:
    """After the RP's configuration moves from from_alg to to_alg, it must
    reject an ID Token signed with from_alg, even though the old key is
    still in the JWK Set (Core, Section 10.1.1 keeps recently decommissioned
    keys published) and the signature is valid.

    5.1  RP configured for from_alg accepts a from_alg ID Token (baseline)
    5.2  the OP publishes a to_alg key next to the old one, the client's
         ID Token algorithm changes to to_alg (requirement 4), and the RP's
         configuration changes to to_alg without a code change: the RP
         accepts a to_alg ID Token
    5.3  the RP rejects a from_alg ID Token signed by the old key, which is
         still published. Only meaningful if 5.2 passed.
    5.4  the RP rejects a to_alg ID Token naming the new key but signed by a
         key the OP never published, so 5.3 did not pass on the alg header
         alone.

    The new algorithm is one PyJWT can verify today. The case that matters
    most is a move off ES256 to ML-DSA; what the test checks is that the
    RP enforces its configured algorithm, not which algorithm that is."""
    result = CheckResult(f"T5 downgrade, {from_alg} to {to_alg} (requirement 5)")
    clock = FakeClock()
    op = MockOP(clock).start()
    try:
        old = generate(from_alg, f"t5-{from_alg.lower()}")
        op.add_key(old)
        client = op.register("t5-client", from_alg)
        rp = make_rp(op.issuer, client.client_id, clock, accepted_algs=[from_alg])

        before = rp.validate(op.issue_id_token(client.client_id))
        if not before.accepted:
            result.fail(f"5.1 setup: RP rejected {_a(from_alg)} ID Token signed with a published key ({before.reason})")
            return result
        result.ok(f"5.1 RP configured for {from_alg} accepted {_a(from_alg)} ID Token ({before.reason})")

        new = generate(to_alg, f"t5-{to_alg.lower()}")
        op.add_key(new)
        op.admin_set_alg(client.client_id, to_alg)
        rp.set_accepted_algs([to_alg])
        # Move past the maximum cache period so every RP that meets
        # requirement 2 sees the new JWK Set, whatever its re-fetch policy.
        clock.advance(max_cache_seconds + 1)
        result.note(f"rollover: OP publishes {new.kid} and still publishes {old.kid}; "
                    f"client and RP configuration changed to {to_alg}")

        after = rp.validate(op.issue_id_token(client.client_id))
        if after.accepted:
            result.ok(f"5.2 RP accepted {_a(to_alg)} ID Token after the change ({after.reason})")
        else:
            result.fail(f"5.2 RP rejected {_a(to_alg)} ID Token after its configuration changed to {to_alg} ({after.reason})")

        downgrade = rp.validate(op.issue_id_token(client.client_id, kid=old.kid))
        if downgrade.accepted:
            result.fail(f"5.3 RP accepted {_a(from_alg)} ID Token signed by the old key {old.kid}, "
                        f"which is still published, after moving to {to_alg}")
        elif not after.accepted:
            result.note(f"5.3 RP rejected the {from_alg} ID Token ({downgrade.reason}); "
                        "not meaningful, since it also rejected the valid token in 5.2")
        else:
            result.ok(f"5.3 RP rejected {_a(from_alg)} ID Token signed by the still-published old key ({downgrade.reason})")

        rogue = generate(to_alg, "t5-rogue")  # never published
        forged = rp.validate(rogue.sign(op.id_token_claims(client.client_id), kid=new.kid))
        if forged.accepted:
            result.fail(f"5.4 RP accepted {_a(to_alg)} ID Token naming {new.kid} but signed by an unpublished key: "
                        "it does not check ID Token signatures, so 5.3 passed on the alg header alone")
        elif not after.accepted:
            result.note(f"5.4 RP rejected {_a(to_alg)} ID Token signed by an unpublished key ({forged.reason}); "
                        "not meaningful, since it also rejected the valid token in 5.2")
        else:
            result.ok(f"5.4 RP rejected {_a(to_alg)} ID Token signed by an unpublished key ({forged.reason})")
    finally:
        op.stop()
    return result
