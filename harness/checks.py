"""The T1 to T5 checks.

Each check takes a factory for the implementation under test and returns
a CheckResult listing every step, so the same checks can run against the
reference implementations, the non-conforming controls, or an adapter for
a real RP or OP.

  make_rp(issuer, client_id, clock, accepted_algs) -> object with validate(token)
      (T5 also calls set_accepted_algs(algs) on it; T1, T2, T3 and T5 run on
      another token type also pass token_type=..., see harness/token_types.py)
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
from .keys import (PublishedOnlyKey, SigningKey, generate, malformed_keys, ml_dsa_44_key,
                   unregistered_alg_key, unregistered_crv_key, unregistered_kty_key)
from .mock_op import MockOP
from .reference_rp import MAX_CACHE_SECONDS, MIN_REFETCH_SECONDS, ReferenceRP
from .token_types import ID_TOKEN, TokenType

RPFactory = Callable[..., Any]
OPFactory = Callable[[FakeClock], MockOP]


@dataclass
class CheckResult:
    test: str
    passed: bool = True
    steps: list[str] = field(default_factory=list)
    # Counts a check measured, for tests to assert on; not in the report.
    counts: dict[str, int] = field(default_factory=dict)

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


def _a_word(label: str) -> str:
    """The indefinite article for a token label (an ID Token, a logout token)."""
    return f"{'an' if label[:1] in 'AEIOU' else 'a'} {label}"


def _on(token_type: TokenType) -> str:
    """Suffix for a check title when it runs on a token other than an ID Token."""
    return "" if token_type is ID_TOKEN else f", {token_type.label}s"


def _make_rp(make_rp: RPFactory, issuer: str, client_id: str, clock: FakeClock,
             accepted_algs: list[str], token_type: TokenType) -> Any:
    """Build the RP under test. token_type is passed only when it is not the
    ID Token, so an adapter written for ID Tokens alone keeps working."""
    if token_type is ID_TOKEN:
        return make_rp(issuer, client_id, clock, accepted_algs=accepted_algs)
    return make_rp(issuer, client_id, clock, accepted_algs=accepted_algs, token_type=token_type)


def _alg_of(token: str) -> str:
    return jwt.get_unverified_header(token)["alg"]


# T1: unknown key types in the JWK Set (requirement 1)

def _t1_login(make_rp: RPFactory, leading: list, key: SigningKey,
              signer: SigningKey, token_type: TokenType) -> Any:
    """One step of T1 on a fresh OP and RP: publish the leading keys, then
    key; sign a token of token_type naming key's kid with signer; return
    the RP's result."""
    clock = FakeClock()
    op = MockOP(clock).start()
    try:
        for extra in leading:
            op.add_key(extra)
        op.add_key(key)
        client = op.register("t1-client", key.alg)
        rp = _make_rp(make_rp, op.issuer, client.client_id, clock, [key.alg], token_type)
        claims = op.token_claims(client.client_id, token_type)
        return rp.validate(signer.sign(claims, kid=key.kid, typ=token_type.typ))
    finally:
        op.stop()


def _t1_accepts(result: CheckResult, make_rp: RPFactory, key: SigningKey, token_type: TokenType,
                steps: list[tuple[str, str, list]]) -> dict[str, bool]:
    """Run each (step, label, leading keys) as a login that must be
    accepted, record it on result, and return which steps were."""
    t = token_type.label
    accepted_with: dict[str, bool] = {}
    for step, label, leading in steps:
        outcome = _t1_login(make_rp, leading, key, key, token_type)
        accepted_with[step] = outcome.accepted
        if outcome.accepted:
            result.ok(f"{step} {label}: RP accepted the ES256 {t} ({outcome.reason})")
        else:
            result.fail(f"{step} {label}: RP rejected the ES256 {t} ({outcome.reason})")
    return accepted_with


def check_t1_unknown_key_type(make_rp: RPFactory = ReferenceRP,
                              token_type: TokenType = ID_TOKEN) -> CheckResult:
    """A JWK Set that lists a key the RP cannot use, before the key that
    signed the token, must not stop the RP from using that key. Each step
    runs on a fresh OP and RP, so no step depends on another's cache.

    1.1  ES256 key only: accepted (baseline)
    1.2  RFC 9964 ML-DSA-44 key (kty AKP) listed first: accepted
    1.3  key with an unregistered kty listed first: accepted
    1.4  as 1.2, but the token is signed by a key the OP never published:
         rejected. This shows the RP still checks signatures against the
         JWK Set; an RP that does not cannot fail 1.2, 1.3, 1.5 or 1.6.
    1.5  P-256 key with an unregistered alg listed first: accepted
    1.6  EC key on an unregistered crv, without alg, listed first: accepted.
         If the RP rejects it, the same key is tried with crv P-256. An RP
         that rejects that too may object to the missing alg (optional in
         RFC 7517, Section 4.4), and a note in the report says so.

    1.5 and 1.6 cover the rest of requirement 1 (an unrecognized crv or alg,
    not only kty). They run after 1.4 so that the numbering of the earlier
    steps stays as it was.

    token_type selects the token the RP validates: an ID Token (default),
    a back-channel logout token or an RFC 9068 JWT access token."""
    t = token_type.label
    result = CheckResult(f"T1 unknown key type{_on(token_type)} (requirement 1)")
    key = generate("ES256", "t1-es256")
    rogue = generate("ES256", "t1-rogue")  # never published
    mldsa = ml_dsa_44_key("t1-ml-dsa-44")
    future = unregistered_kty_key("t1-future")
    future_alg = unregistered_alg_key("t1-future-alg")
    future_crv = unregistered_crv_key("t1-future-crv")

    accepted_with = _t1_accepts(result, make_rp, key, token_type, [
        ("1.1", "JWK Set with the ES256 key only", []),
        ("1.2", "ML-DSA-44 key (kty AKP) listed before the ES256 key", [mldsa]),
        ("1.3", f"key with kty {future.jwk['kty']} listed before the ES256 key", [future]),
    ])

    forged = _t1_login(make_rp, [mldsa], key, rogue, token_type)
    if forged.accepted:
        result.fail(f"1.4 RP accepted {_a_word(t)} naming the ES256 key but signed by an unpublished key: "
                    f"it does not check {t} signatures against the JWK Set, so 1.2, 1.3, "
                    "1.5 and 1.6 say nothing about its key handling")
    elif not accepted_with["1.2"]:
        result.note(f"1.4 RP rejected {_a_word(t)} signed by an unpublished key ({forged.reason}); "
                    "not meaningful, since it already rejected the JWK Set in 1.2")
    else:
        result.ok(f"1.4 RP rejected {_a_word(t)} signed by an unpublished key ({forged.reason})")

    accepted_with |= _t1_accepts(result, make_rp, key, token_type, [
        ("1.5", f"P-256 key with alg {future_alg.jwk['alg']} listed before the ES256 key", [future_alg]),
        ("1.6", f"EC key with crv {future_crv.jwk['crv']} listed before the ES256 key", [future_crv]),
    ])
    if accepted_with["1.1"] and not accepted_with["1.6"]:
        known_crv = PublishedOnlyKey(kid=future_crv.kid, alg="", jwk={**future_crv.jwk, "crv": "P-256"})
        retry = _t1_login(make_rp, [known_crv], key, key, token_type)
        if not retry.accepted:
            result.note(f"1.6 RP also rejected the {t} when the same key had crv P-256 ({retry.reason}); "
                        "the cause may be the missing alg, not the crv")
    return result


def check_t1_malformed_key(make_rp: RPFactory = ReferenceRP,
                           token_type: TokenType = ID_TOKEN) -> CheckResult:
    """A malformed key listed before the key that signed the token must not
    stop the RP from using that key. Requirement 1 covers only a kty, crv or
    alg the RP does not recognize, so this is a separate check and does not
    change the verdict of check_t1_unknown_key_type. An RP should pass both
    before it sends the signal in draft-campbell-accept-jwks, whose Section 4
    makes skipping malformed keys a MUST (a SHOULD in RFC 7517, Section 5).

    M.1         ES256 key only: accepted (baseline)
    M.2 to M.7  one key from malformed_keys listed first: accepted
    M.8         as M.2, but the token is signed by a key the OP never
                published: rejected, so the RP does check signatures

    token_type is as in check_t1_unknown_key_type."""
    t = token_type.label
    result = CheckResult(f"T1 malformed key{_on(token_type)} (RFC 7517 Section 5)")
    key = generate("ES256", "t1-es256")
    rogue = generate("ES256", "t1-rogue")  # never published
    malformed = malformed_keys("t1-malformed")

    accepted_with = _t1_accepts(result, make_rp, key, token_type, [
        ("M.1", "JWK Set with the ES256 key only", []),
        *((f"M.{number}", f"{label}, listed before the ES256 key", [bad])
          for number, (label, bad) in enumerate(malformed, start=2)),
    ])

    forged = _t1_login(make_rp, [malformed[0][1]], key, rogue, token_type)
    if forged.accepted:
        result.fail(f"M.8 RP accepted {_a_word(t)} naming the ES256 key but signed by an unpublished key: "
                    f"it does not check {t} signatures against the JWK Set, so M.2 to M.7 "
                    "say nothing about its key handling")
    elif not accepted_with["M.2"]:
        result.note(f"M.8 RP rejected {_a_word(t)} signed by an unpublished key ({forged.reason}); "
                    "not meaningful, since it already rejected the JWK Set in M.2")
    else:
        result.ok(f"M.8 RP rejected {_a_word(t)} signed by an unpublished key ({forged.reason})")
    return result


# T2: cache bound (requirement 2)

def check_t2_cache_bound(make_rp: RPFactory = ReferenceRP,
                         max_cache_seconds: float = MAX_CACHE_SECONDS,
                         token_type: TokenType = ID_TOKEN) -> CheckResult:
    """A key withdrawn from the JWK Set must stop being accepted once the
    maximum cache period has passed, whatever the OP's cache headers said.

    Run twice: with an explicit max-age of seven days, and with no
    explicit freshness at all. In each run the RP must first reject a
    token that names a published kid but is signed by a key the OP never
    published; an RP that accepts it does not check signatures against the
    JWK Set, so what it does with a withdrawn key says nothing about its
    cache.

    token_type selects the token the RP validates: an ID Token (default),
    a back-channel logout token or an RFC 9068 JWT access token. The cache
    bound is about the JWK Set, so it applies to every token the RP checks
    against it."""
    t = token_type.label
    result = CheckResult(f"T2 cache bound{_on(token_type)} (requirement 2)")
    scenarios = [
        ("Cache-Control: max-age=604800 (7 days)", "public, max-age=604800"),
        ("no Cache-Control header", None),
    ]
    for label, cache_control in scenarios:
        clock = FakeClock()
        op = MockOP(clock).start()
        try:
            old, new = generate("ES256", "t2-old"), generate("ES256", "t2-new")
            rogue = generate("ES256", "t2-rogue")  # never published
            op.add_key(old)
            op.add_key(new)
            op.cache_control = cache_control
            client = op.register("t2-client", "ES256")
            rp = _make_rp(make_rp, op.issuer, client.client_id, clock, ["ES256"], token_type)

            first = rp.validate(op.issue_token(client.client_id, token_type, kid=old.kid))
            if not first.accepted:
                result.fail(f"[{label}] setup: RP rejected {_a_word(t)} signed with a published key ({first.reason})")
                continue
            forged = rp.validate(rogue.sign(op.token_claims(client.client_id, token_type),
                                            kid=old.kid, typ=token_type.typ))
            if forged.accepted:
                result.fail(f"[{label}] RP accepted {_a_word(t)} naming {old.kid} but signed by an unpublished key: "
                            f"it does not check {t} signatures against the JWK Set, so the cache steps "
                            "say nothing about its cache")
                continue
            result.ok(f"[{label}] RP rejected {_a_word(t)} signed by an unpublished key ({forged.reason})")

            op.withdraw(old.kid)
            clock.advance(max_cache_seconds + 1)
            fetches_before = len(op.jwks_fetches)
            after = rp.validate(op.issue_token(client.client_id, token_type, kid=old.kid))
            refetched = len(op.jwks_fetches) > fetches_before
            if after.accepted:
                result.fail(f"[{label}] RP still accepted the withdrawn key {max_cache_seconds + 1:.0f}s after fetching the JWK Set")
            else:
                result.ok(f"[{label}] RP rejected the withdrawn key after the maximum cache period "
                          f"({'re-fetched the JWK Set' if refetched else 'no re-fetch seen'}: {after.reason})")
            still_valid = rp.validate(op.issue_token(client.client_id, token_type, kid=new.kid))
            if still_valid.accepted:
                result.ok(f"[{label}] RP still accepted {_a_word(t)} signed with the key that remained published")
            else:
                result.fail(f"[{label}] RP rejected {_a_word(t)} signed with a key that is still published ({still_valid.reason})")
        finally:
            op.stop()
    return result


# T3: re-fetch on an unknown kid, rate-limited (requirement 3)

def check_t3_refetch(make_rp: RPFactory = ReferenceRP, burst: int = 20,
                     min_refetch_seconds: float = MIN_REFETCH_SECONDS,
                     token_type: TokenType = ID_TOKEN) -> CheckResult:
    """While its cached JWK Set is still fresh, the RP must fetch it again
    for a token that names a newly published kid, and accept the token.
    The OP then moves its jwks_uri and publishes a key only at the new
    location, while the old location still serves the old keys: the RP
    must retrieve the metadata again, fetch the JWK Set from the new
    jwks_uri, and accept the token. A burst of tokens naming kids that do
    not exist must not cause more than one JWK Set fetch, or more than one
    metadata fetch, per rate-limit interval.

    Before that, the RP must reject a token that names its cached kid but
    is signed by a key the OP never published. An RP that accepts it does
    not check signatures against the JWK Set: it would accept the new key's
    token without fetching anything, and pass the rate limit only because
    it never fetches, so the later steps say nothing about its re-fetching
    and the check stops there.

    token_type selects the token the RP validates: an ID Token (default),
    a back-channel logout token or an RFC 9068 JWT access token. A forged
    logout token or access token can trigger a fetch just as a forged ID
    Token can, so the rate limit applies to all three."""
    t = token_type.label
    result = CheckResult(f"T3 re-fetch on unknown kid{_on(token_type)} (requirement 3)")
    clock = FakeClock()
    op = MockOP(clock).start()
    try:
        op.cache_control = "public, max-age=86400"
        first = generate("ES256", "t3-first")
        op.add_key(first)
        client = op.register("t3-client", "ES256")
        rp = _make_rp(make_rp, op.issuer, client.client_id, clock, ["ES256"], token_type)
        warm = rp.validate(op.issue_token(client.client_id, token_type, kid=first.kid))
        if not warm.accepted:
            result.fail(f"setup: RP rejected {_a_word(t)} signed with a published key ({warm.reason})")
            return result

        forger = generate("ES256", "t3-forger")  # never published
        forged = rp.validate(forger.sign(op.token_claims(client.client_id, token_type),
                                         kid=first.kid, typ=token_type.typ))
        if forged.accepted:
            result.fail(f"RP accepted {_a_word(t)} naming {first.kid} but signed by an unpublished key: "
                        f"it does not check {t} signatures against the JWK Set, so the re-fetch and "
                        "rate limit steps say nothing about it")
            return result
        result.ok(f"RP rejected {_a_word(t)} signed by an unpublished key ({forged.reason})")

        clock.advance(3600)  # well inside the one-day freshness lifetime
        added = generate("ES256", "t3-added")
        op.add_key(added)
        fetches_before = len(op.jwks_fetches)
        metadata_before = len(op.metadata_fetches)
        new_token = rp.validate(op.issue_token(client.client_id, token_type, kid=added.kid))
        refetched = len(op.jwks_fetches) - fetches_before
        result.counts["new_key_metadata_fetches"] = len(op.metadata_fetches) - metadata_before
        if new_token.accepted and refetched >= 1:
            result.ok(f"RP fetched the JWK Set again for an unfamiliar kid and accepted the {t}")
        elif new_token.accepted:
            result.fail(f"RP accepted {_a_word(t)} signed with the new key without a fetch the mock OP could see")
        else:
            result.fail(f"RP rejected {_a_word(t)} signed with a newly published key ({new_token.reason})")

        clock.advance(min_refetch_seconds + 1)
        old_path = op.jwks_path
        op.move_jwks_uri("/jwks-moved")
        moved = generate("ES256", "t3-moved")
        op.add_key(moved)  # published at the new jwks_uri only
        metadata_before = len(op.metadata_fetches)
        moved_token = rp.validate(op.issue_token(client.client_id, token_type, kid=moved.kid))
        read_metadata = len(op.metadata_fetches) - metadata_before
        result.counts["moved_metadata_fetches"] = read_metadata
        read_new_uri = len(op.jwks_fetches_by_path.get(op.jwks_path, []))
        if moved_token.accepted and read_metadata >= 1 and read_new_uri >= 1:
            result.ok(f"after the OP moved its jwks_uri, RP retrieved the metadata again, fetched the "
                      f"JWK Set from the new jwks_uri and accepted {_a_word(t)} signed with a key "
                      "published only there")
        elif moved_token.accepted:
            result.fail(f"RP accepted {_a_word(t)} signed with a key published only at the moved jwks_uri "
                        "without a metadata and JWK Set fetch the mock OP could see")
        else:
            result.fail(f"after the OP moved its jwks_uri from {old_path} to {op.jwks_path}, RP rejected "
                        f"{_a_word(t)} signed with a key published only at the new location "
                        f"({moved_token.reason})")

        rogue = generate("ES256", "t3-rogue")  # never published
        op.add_key(rogue, publish=False)
        clock.advance(min_refetch_seconds + 1)
        fetches_before = len(op.jwks_fetches)
        metadata_before = len(op.metadata_fetches)
        accepted = 0
        for i in range(burst):
            token = rogue.sign(op.token_claims(client.client_id, token_type), kid=f"unknown-{i}",
                               typ=token_type.typ)
            if rp.validate(token).accepted:
                accepted += 1
            clock.advance(0.1)
        burst_fetches = len(op.jwks_fetches) - fetches_before
        burst_metadata = len(op.metadata_fetches) - metadata_before
        result.counts["burst_metadata_fetches"] = burst_metadata
        if accepted:
            result.fail(f"RP accepted {accepted} {t}(s) naming kids that are not in the JWK Set")
        else:
            result.ok(f"RP rejected all {burst} {t}s naming unknown kids")
        window = burst * 0.1
        allowed = 1 + int(window // min_refetch_seconds)
        if burst_fetches <= allowed:
            result.ok(f"those {burst} {t}s caused {burst_fetches} JWK Set fetch(es) in {window:.0f}s (limit {allowed})")
        else:
            result.fail(f"those {burst} {t}s caused {burst_fetches} JWK Set fetches in {window:.0f}s (limit {allowed})")
        if burst_metadata <= allowed:
            result.ok(f"those {burst} {t}s caused {burst_metadata} metadata fetch(es) in {window:.0f}s (limit {allowed})")
        else:
            result.fail(f"those {burst} {t}s caused {burst_metadata} metadata fetches in {window:.0f}s (limit {allowed})")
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
                       max_cache_seconds: float = MAX_CACHE_SECONDS,
                       token_type: TokenType = ID_TOKEN) -> CheckResult:
    """After the RP's configuration moves from from_alg to to_alg, it must
    reject a token signed with from_alg, even though the old key is still
    in the JWK Set (Core, Section 10.1.1 keeps recently decommissioned keys
    published) and the signature is valid.

    5.1  RP configured for from_alg accepts a from_alg token (baseline)
    5.2  the OP publishes a to_alg key next to the old one, the client's
         signing algorithm changes to to_alg (requirement 4), and the RP's
         configuration changes to to_alg without a code change: the RP
         accepts a to_alg token
    5.3  the RP rejects a from_alg token signed by the old key, which is
         still published. Only meaningful if 5.2 passed.
    5.4  the RP rejects a to_alg token naming the new key but signed by a
         key the OP never published, so 5.3 did not pass on the alg header
         alone.

    token_type selects the token: an ID Token (default), a back-channel
    logout token or an RFC 9068 JWT access token. The mock OP signs all
    three with the client's registered algorithm.

    The new algorithm is one PyJWT can verify today. The case that matters
    most is a move off ES256 to ML-DSA; what the test checks is that the
    RP enforces its configured algorithm, not which algorithm that is."""
    t = token_type.label
    result = CheckResult(f"T5 downgrade, {from_alg} to {to_alg}{_on(token_type)} (requirement 5)")
    clock = FakeClock()
    op = MockOP(clock).start()
    try:
        old = generate(from_alg, f"t5-{from_alg.lower()}")
        op.add_key(old)
        client = op.register("t5-client", from_alg)
        rp = _make_rp(make_rp, op.issuer, client.client_id, clock, [from_alg], token_type)

        before = rp.validate(op.issue_token(client.client_id, token_type))
        if not before.accepted:
            result.fail(f"5.1 setup: RP rejected {_a(from_alg)} {t} signed with a published key ({before.reason})")
            return result
        result.ok(f"5.1 RP configured for {from_alg} accepted {_a(from_alg)} {t} ({before.reason})")

        new = generate(to_alg, f"t5-{to_alg.lower()}")
        op.add_key(new)
        op.admin_set_alg(client.client_id, to_alg)
        rp.set_accepted_algs([to_alg])
        # Move past the maximum cache period so every RP that meets
        # requirement 2 sees the new JWK Set, whatever its re-fetch policy.
        clock.advance(max_cache_seconds + 1)
        result.note(f"rollover: OP publishes {new.kid} and still publishes {old.kid}; "
                    f"client and RP configuration changed to {to_alg}")

        after = rp.validate(op.issue_token(client.client_id, token_type))
        if after.accepted:
            result.ok(f"5.2 RP accepted {_a(to_alg)} {t} after the change ({after.reason})")
        else:
            result.fail(f"5.2 RP rejected {_a(to_alg)} {t} after its configuration changed to {to_alg} ({after.reason})")

        downgrade = rp.validate(op.issue_token(client.client_id, token_type, kid=old.kid))
        if downgrade.accepted:
            result.fail(f"5.3 RP accepted {_a(from_alg)} {t} signed by the old key {old.kid}, "
                        f"which is still published, after moving to {to_alg}")
        elif not after.accepted:
            result.note(f"5.3 RP rejected the {from_alg} {t} ({downgrade.reason}); "
                        "not meaningful, since it also rejected the valid token in 5.2")
        else:
            result.ok(f"5.3 RP rejected {_a(from_alg)} {t} signed by the still-published old key ({downgrade.reason})")

        rogue = generate(to_alg, "t5-rogue")  # never published
        forged_token = rogue.sign(op.token_claims(client.client_id, token_type), kid=new.kid,
                                  typ=token_type.typ)
        forged = rp.validate(forged_token)
        if forged.accepted:
            result.fail(f"5.4 RP accepted {_a(to_alg)} {t} naming {new.kid} but signed by an unpublished key: "
                        f"it does not check {t} signatures, so 5.3 passed on the alg header alone")
        elif not after.accepted:
            result.note(f"5.4 RP rejected {_a(to_alg)} {t} signed by an unpublished key ({forged.reason}); "
                        "not meaningful, since it also rejected the valid token in 5.2")
        else:
            result.ok(f"5.4 RP rejected {_a(to_alg)} {t} signed by an unpublished key ({forged.reason})")
    finally:
        op.stop()
    return result
