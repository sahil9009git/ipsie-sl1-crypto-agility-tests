# IPSIE SL1 crypto agility tests

Draft conformance tests for the crypto agility requirements proposed for the IPSIE SL1 OpenID Connect profile in openid/ipsie-openid-sl1#16 (https://github.com/openid/ipsie-openid-sl1/issues/16). The tests are written so they can also exercise the Verifier Processing Rules in OSKAN (https://github.com/dickhardt/oskan).

| Test | Requirement | What it checks | Owner | Status |
|---|---|---|---|---|
| T1 Unknown key type | 1 | A JWK Set lists an RFC 9964 ML-DSA-44 key (kty AKP) before an ES256 key; the RP still accepts an ES256-signed ID Token | Tejaswi Suresh | Pull request welcome |
| T2 Cache bound | 2 | Once a withdrawn key's maximum cache period has passed, the RP rejects an ID Token signed with it | Sahil Arora | Implemented |
| T3 Re-fetch on unknown kid | 3 | The RP re-fetches the JWK Set for a newly published kid and accepts the ID Token; re-fetches are rate-limited | Sahil Arora | Implemented |
| T4 Algorithm change | 4 | Changing the RP's ID Token signing algorithm by configuration or RFC 7592 makes the OP sign the next ID Token with it | Sahil Arora | Implemented |
| T5 Downgrade | 5 | With the old key still published, the RP rejects an ID Token signed with an algorithm it no longer accepts | Tejaswi Suresh | Pull request welcome |

## Running the tests

```
pip install -r requirements.txt
python -m pytest -v          # the test suite
python -m harness.report     # a step-by-step report for each check
```

Each check runs against a reference implementation, which must pass, and against non-conforming controls that each break one requirement, which must fail. That shows each test catches the failure it is meant to catch.

## What the tests do

**T2, cache bound.** The mock OP publishes two keys and the RP validates a token, so it has the JWK Set cached. The OP then withdraws one key, and the test moves the shared clock 24 hours and one second forward. The RP must now reject a token signed with the withdrawn key, and still accept one signed with the key that remains. The test runs twice: once with `Cache-Control: max-age=604800` (seven days), and once with no cache headers at all, so an RP fails if it trusts a long max-age or assigns its own heuristic lifetime.

**T3, re-fetch on an unknown kid.** While the RP's cached JWK Set is still fresh (one-day max-age, one hour in), the OP publishes a new key and signs a token with it. The RP must fetch the JWK Set again and accept the token. The test then sends 20 tokens naming kids that do not exist, over two seconds. The RP must reject them all and fetch the JWK Set at most once in that window (the reference RP re-fetches at most once a minute).

**T4, algorithm change.** The OP registers a client for ES256 and then changes it to PS256 without re-registration, by administrative configuration and by an RFC 7592 client configuration update. The next ID Token must be signed with PS256, and an RP that accepts only PS256 must accept it. Requirement 4 allows either route, so an OP passes if at least one works. An RFC 7592 endpoint must also refuse an update without the client's registration access token. The test also runs ES256 to EdDSA and PS256 to ES256.

## Layout

- `harness/mock_op.py`: a mock OP over HTTP on localhost: discovery, a JWK Set whose `Cache-Control` the test sets, an RFC 7592 client configuration endpoint, and a log of JWK Set fetches.
- `harness/reference_rp.py`: an RP that follows the proposed requirements, built on PyJWT.
- `harness/controls.py`: non-conforming RPs and OPs, each breaking one requirement.
- `harness/checks.py`: the T2, T3 and T4 checks, each returning a step-by-step result.
- `harness/clock.py`: the clock the tests advance instead of waiting.
- `tests/`: the pytest suite.

## Testing your own RP or OP

A check takes a factory for the implementation under test. For an RP, write an adapter with the same constructor as `ReferenceRP` (`issuer`, `client_id`, `clock`, `accepted_algs`) and a `validate(id_token)` method that returns a `Result`. The adapter has to let the test drive the RP's clock, because T2 observes the RP more than 24 hours after it fetched the JWK Set; for a library that reads the system clock, patch its time source or configure a shorter maximum and pass it as `max_cache_seconds`. For an OP, subclass `MockOP` so that `admin_set_alg`, the client configuration endpoint and `issue_id_token` drive the real OP.

## Contributing

Pull requests are welcome from IPSIE working group participants who have signed the OpenID Foundation contribution agreement. Discussion happens on the IPSIE mailing list and in openid/ipsie-openid-sl1#16.
