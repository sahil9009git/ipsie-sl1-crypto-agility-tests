# IPSIE SL1 crypto agility tests

Draft conformance tests for the crypto agility requirements proposed for the IPSIE SL1 OpenID Connect profile in openid/ipsie-openid-sl1#16 (https://github.com/openid/ipsie-openid-sl1/issues/16). The tests are written so they can also exercise the Verifier Processing Rules in OSKAN (https://github.com/dickhardt/oskan).

| Test | Requirement | What it checks | Owner | Status |
|---|---|---|---|---|
| T1 Unknown key type | 1 | A JWK Set lists an RFC 9964 ML-DSA-44 key (kty AKP), or a key with an unregistered kty, alg or crv, before an ES256 key; the RP still accepts an ES256-signed token (ID Token, logout token or JWT access token) | Tejaswi Naidu | Implemented |
| T1 Malformed key | RFC 7517 Section 5 | As T1, but the key listed first is malformed (a missing member, a wrong length or type, a point off the curve) | Tejaswi Naidu | Implemented |
| T2 Cache bound | 2 | Once a withdrawn key's maximum cache period has passed, the RP rejects a token (ID Token, logout token or JWT access token) signed with it | Sahil Arora | Implemented |
| T3 Re-fetch on unknown kid | 3 | The RP re-fetches the JWK Set for a newly published kid and accepts the token (ID Token, logout token or JWT access token), follows a moved `jwks_uri` through the metadata, and rate-limits both | Sahil Arora | Implemented |
| T4 Algorithm change | 4 | Changing the RP's ID Token signing algorithm by configuration or RFC 7592 makes the OP sign the next ID Token with it | Sahil Arora | Implemented |
| T5 Downgrade | 5 | With the old key still published, the RP rejects a token (ID Token, logout token or JWT access token) signed with an algorithm it no longer accepts | Tejaswi Naidu | Implemented |

## Running the tests

```
pip install -r requirements.txt
python -m pytest -v          # the test suite
python -m harness.report     # a step-by-step report for each check
```

Each check runs against a reference implementation, which must pass, and against non-conforming controls that each break one requirement, which must fail. That shows each test catches the failure it is meant to catch.

## What the tests do

**T1, unknown key type.** Each step runs on a fresh mock OP and RP. The OP publishes an ES256 key alone (1.1), after an RFC 9964 ML-DSA-44 key with kty `AKP` (1.2), and after a key whose kty is not registered at all (1.3), and the RP must accept an ES256 ID Token in every case. Step 1.3 keeps the test from depending on the RP's view of AKP in particular. In 1.4 the JWK Set is the one from 1.2 but the token is signed by a key the OP never published, and the RP must reject it. That shows the RP still checks signatures against the JWK Set: an RP that skips ID Token signature checks (OpenID Connect Core, Section 3.1.3.7, step 6) cannot fail 1.2, 1.3, 1.5 or 1.6, so T1 says nothing about it. If the RP rejected the set in 1.2, its rejection in 1.4 is reported as not meaningful. Steps 1.5 and 1.6 cover the rest of requirement 1: a valid P-256 key whose `alg` is not registered (1.5), and a P-256 key without `alg` whose `crv` is changed to one that is not registered (1.6), each listed before the ES256 key, and the RP must accept the ES256 token both times. Each has one unrecognized value in an otherwise usable key. If the RP fails 1.6, the same key is tried with its `crv` set back to P-256; if the RP rejects that too, the report notes that the cause may be the missing `alg`, which RFC 7517, Section 4.4 makes optional. They run after 1.4 so the earlier step numbers stay the same. Similar cases, run against six JWT libraries with their default options, are in `survey/accept_probe.py`; there the key with an unknown `alg` is an RSA key, and the key on an unknown curve also has an unknown `alg`.

**T1, malformed key.** A second check, `check_t1_malformed_key`, lists one malformed key ahead of the ES256 key: an ML-DSA-44 key without `alg` (M.2) or with a `pub` of the wrong length (M.3), and a P-256 key without `y` (M.4), with a number for `x` (M.5), with an `x` that is not base64url (M.6), or with a point that is not on the curve (M.7). The RP must still accept the ES256 token each time. M.1 is the baseline and M.8 is the signature check, as in 1.1 and 1.4. Requirement 1 covers only a kty, crv or alg the RP does not recognize, so this check is separate and does not change an RP's result for requirement 1. RFC 7517, Section 5 says an RP SHOULD ignore such keys, and draft-campbell-accept-jwks-00, Section 4 makes it a MUST for a consumer that sends `Accept: application/jwks+json`, so an RP should pass both T1 checks before it sends that signal.

**T2, cache bound.** The mock OP publishes two keys and the RP validates a token, so it has the JWK Set cached. The OP then withdraws one key, and the test moves the shared clock 24 hours and one second forward. The RP must now reject a token signed with the withdrawn key, and still accept one signed with the key that remains. The test runs twice: once with `Cache-Control: max-age=604800` (seven days), and once with no cache headers at all, so an RP fails if it trusts a long max-age or assigns its own heuristic lifetime. Before withdrawing the key, each run checks that the RP rejects a token naming a published kid but signed by a key the OP never published; an RP that accepts it does not check signatures against the JWK Set, so its handling of the withdrawn key would say nothing about its cache, and the test fails it at that step instead.

**T3, re-fetch on an unknown kid.** While the RP's cached JWK Set is still fresh (one-day max-age, one hour in), the OP publishes a new key and signs a token with it. The RP must fetch the JWK Set again and accept the token. The OP then moves its JWK Set to a new `jwks_uri` and publishes a further key only there, while the old location keeps serving the keys it had: the RP must retrieve the metadata again, fetch the JWK Set from the new `jwks_uri` and accept a token signed with that key. The reference RP reads the metadata only when the re-fetched JWK Set still lacks the kid, so a key published at the same location costs no metadata request. The test then sends 20 tokens naming kids that do not exist, over two seconds. The RP must reject them all and fetch the JWK Set at most once, and the metadata at most once, in that window (the reference RP re-fetches at most once a minute). Before the new key is published, the test checks that the RP rejects a token naming its cached kid but signed by a key the OP never published. An RP that accepts it does not check signatures against the JWK Set, so it would accept the new key's token without a fetch and pass the rate limit only because it never fetches; the test fails it at that step and stops.

**T4, algorithm change.** The OP registers a client for ES256 and then changes it to PS256 without re-registration, by administrative configuration and by an RFC 7592 client configuration update. The next ID Token must be signed with PS256, and an RP that accepts only PS256 must accept it. Requirement 4 allows either route, so an OP passes if at least one works. An RFC 7592 endpoint must also refuse an update without the client's registration access token. The test also runs ES256 to EdDSA and PS256 to ES256.

**T5, downgrade.** The RP accepts ES256 (5.1). The OP then publishes a PS256 key and keeps the old ES256 key in the JWK Set, as Core Section 10.1.1 does for recently decommissioned keys; the client's ID Token algorithm moves to PS256, and the RP's configuration moves to PS256 through `set_accepted_algs`, without a code change. The RP must accept a PS256 ID Token (5.2) and reject an ES256 ID Token validly signed by the old key that is still published (5.3): the algorithm is the only reason to reject it. Step 5.4 sends a PS256 token signed by an unpublished key, so an RP cannot pass 5.3 on the alg header while skipping signature checks. Steps 5.3 and 5.4 are reported as not meaningful if the RP rejected the valid token in 5.2. The test also runs ES256 to EdDSA and PS256 to ES256. The move that matters most is off ES256 to ML-DSA; PS256 stands in until PyJWT can verify ML-DSA, since the test checks that the RP enforces its configured algorithm, not which algorithm that is.

## Token types

Requirements 1, 2, 3 and 5 are about how an RP treats a JWK Set and the algorithms it accepts, not about ID Tokens as such, so T1, T2, T3 and T5 take the token type as a parameter (`token_type=`, from `harness/token_types.py`). T4 tests the OP rather than the RP, so it does not take one:

- `ID_TOKEN` (the default).
- `LOGOUT_TOKEN`: an OpenID Connect Back-Channel Logout 1.0 logout token, with `typ` `logout+jwt`, the back-channel logout event, `jti` and `sid`. Section 2.4 signs it with the same keys as ID Tokens, and Section 2.6 requires the RP to validate its signature the same way.
- `ACCESS_TOKEN`: an RFC 9068 JWT access token, with `typ` `at+jwt`, `client_id`, `jti`, and the resource server as its audience. Section 4 requires the resource server to validate its signature with the keys the authorization server publishes.

An RP that skips the ID Token signature check under Core Section 3.1.3.7, step 6 never uses the JWK Set for ID Tokens, so T1, T2, T3 and T5 cannot see its key handling through ID Tokens. Neither specification above has that exception, so running the same checks on logout tokens or access tokens observes the RP's JWK Set handling whatever it does with ID Tokens. The mock OP signs all three types for a client with the algorithm the client registered, from the same JWK Set, and the T5 rollover changes that algorithm for all of them.

The reference RP also refuses a token of one type presented as another (an ID Token where a logout token is expected, a logout token where an access token is expected, and so on), by its `typ` header and its claims, so a check on one type cannot pass on another (`tests/test_token_types.py`).

## Layout

- `harness/mock_op.py`: a mock OP over HTTP on localhost: discovery, a JWK Set whose `Cache-Control` and location the test sets, an RFC 7592 client configuration endpoint, and a log of JWK Set and metadata fetches.
- `harness/reference_rp.py`: an RP that follows the proposed requirements, built on PyJWT.
- `harness/token_types.py`: the token types T1, T2, T3 and T5 run on: claims, `typ` header, audience and type-specific claim checks.
- `harness/keys.py`: signing keys for the mock OP, and published-only and malformed keys for T1 (the ML-DSA-44 public key is in `harness/vectors/`).
- `harness/controls.py`: non-conforming RPs and OPs, each breaking one requirement.
- `harness/checks.py`: the T1 to T5 checks, each returning a step-by-step result.
- `harness/clock.py`: the clock the tests advance instead of waiting.
- `tests/`: the pytest suite.

## Testing your own RP or OP

A check takes a factory for the implementation under test. For an RP, write an adapter with the same constructor as `ReferenceRP` (`issuer`, `client_id`, `clock`, `accepted_algs`) and a `validate(id_token)` method that returns a `Result`; for T5, also `set_accepted_algs(algs)`, which changes the algorithms the RP accepts the way an administrator would. To run T1, T2, T3 or T5 on logout tokens or access tokens, the constructor also takes `token_type`; the ID Token checks never pass it, so an adapter written for ID Tokens alone keeps working. The adapter has to let the test drive the RP's clock, because T2 observes the RP more than 24 hours after it fetched the JWK Set; for a library that reads the system clock, patch its time source or configure a shorter maximum and pass it as `max_cache_seconds`. For an OP, subclass `MockOP` so that `admin_set_alg`, the client configuration endpoint and `issue_id_token` drive the real OP.

## Contributing

Pull requests are welcome from IPSIE working group participants who have signed the OpenID Foundation contribution agreement. Discussion happens on the IPSIE mailing list and in openid/ipsie-openid-sl1#16.

## JWK Set caching survey

`survey/` measures what widely used JWT libraries do with their default options when an OP's JWK Set changes: whether they read `Cache-Control`, how long they cache, whether a withdrawn key is still accepted after 24 hours (the T2 bound), and whether they re-fetch, rate-limited, for an unknown `kid` (T3). See `survey/README.md`.
