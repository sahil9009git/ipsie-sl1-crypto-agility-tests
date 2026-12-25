# JWK Set Caching and Re-fetch in JWT Libraries

Snapshot of 18 December 2026. Draft.

## Purpose

When an OpenID Provider (OP) rotates or withdraws a signing key, what matters is when each Relying Party (RP) sees the change. That depends on how the RP's JWT library caches the JWK Set and when it fetches it again. The OSKAN draft says a Verifier "SHOULD honor the HTTP caching headers on the Key Set response", and "SHOULD retrieve the Key Set again before failing" when a token names a `kid` that is not in its cached copy. The OP survey in dickhardt/oskan records which caching headers OPs send: 7 of 11 OPs send `Cache-Control` on the key set. The proposed IPSIE SL1 crypto agility requirements (openid/ipsie-openid-sl1#16) bound the cache at 24 hours (requirement 2) and require a rate-limited re-fetch on an unknown `kid` (requirement 3).

This survey measures the RP side: what widely used libraries do, with their default options, at runtime. It complements the OSKAN library survey, which covers unknown keys in the set, not caching or re-fetch.

## Method

- A mock OP serves a JWK Set of RSA keys and counts every fetch. Tokens are RS256.
- Each library runs behind a small driver with its default options. Every scenario starts a fresh process, so no cache carries over.
- The drivers can move the library's clock forward: Python drivers shift `time.time` and `time.monotonic`, and Node drivers shift `Date.now` and `performance.now`. One result was checked on the real clock (see Limits).
- Scenarios:
  - **A. Short max-age:** `Cache-Control: max-age=2`. Verify, wait 3 s, verify. Does the library fetch again?
  - **B and C. Lifetime:** with `max-age=604800` (7 days) and with no caching headers. Verify, then step the clock forward 1 min, 5 min, 10 min, 1 h, 12 h, 24 h and 7 d, verifying at each step. When is the first fetch?
  - **F. Withdrawn key (SL1 T2):** the OP publishes k1 and k2, the library caches them, the OP withdraws k1, and the clock moves 24 h and 1 s. Is a token signed with k1 still accepted?
  - **D. New key:** 31 s after warm-up the OP adds k2 and signs with it. 31 s is inside every library's cache lifetime here, and past the 30 s cooldowns in jose and PyJWT. Is the token accepted, and did the library fetch?
  - **E. Forged kids (SL1 T3):** 31 s after warm-up, 20 tokens arrive over about 2 s. Each names a `kid` that does not exist and is signed by an unpublished key. How many fetches?
- Code: `survey.py` (mock OP and scenarios) and `drivers/`. Results: `results/run-2026-12-18.json`.

## Results

| Library | Version | Reads `Cache-Control` | Cache lifetime (7-day max-age / no header) | Withdrawn key after 24 h (F) | New `kid` inside the cache (D) | Fetches for 20 forged `kid`s (E) |
|---|---|---|---|---|---|---|
| PyJWT `PyJWKClient` | 2.15.0 | No | 5 min / 5 min | Rejected | Fetched, accepted | 1 |
| google-auth `id_token.verify_token` | 2.63.7 | No (no cache) | Fetches on every verification | Rejected | Fetched, accepted | 20 |
| jose `createRemoteJWKSet` | 6.3.1 | No | 10 min / 10 min | Rejected | Fetched, accepted | 1 |
| jwks-rsa | 4.1.0 | No | 10 min / 10 min | Rejected | Fetched, accepted | 20 |
| aws-jwt-verify `JwtVerifier` | 5.2.1 | No | Never expires (fetches only for an unknown `kid`) | **Accepted** | Fetched, accepted | 1 |
| cryptojwt `KeyJar` | 1.11.0 | No | 5 min / 5 min | Rejected | **Not fetched; rejected** until the cache expires | 0 |

One more library was surveyed. Its result is withheld while a finding is reported to its maintainers.

## Observations

- **No library reads `Cache-Control`.** All six cache for a fixed period of their own (from none to forever), whatever the OP sends. So an OP's `max-age` neither extends nor shortens what these RPs see, and the "honor the caching headers" approach in OSKAN, and in the PQ guidance draft, does not describe deployed behavior. A requirement stated as a maximum cache lifetime, as in SL1 requirement 2, matches how the libraries actually work.
- **Five of six meet a 24-hour bound,** because their fixed lifetimes are 10 minutes or less. aws-jwt-verify never expires its cache, so a withdrawn key stays accepted until the process restarts or a token names an unknown `kid`.
- **Re-fetch on an unknown `kid` (SL1 requirement 3):** four of six fetch once and accept the new key. google-auth fetches on every verification anyway. cryptojwt's `KeyJar` does not fetch for an unknown `kid`, so a new key is rejected for up to its 300 s cache lifetime after the OP starts using it.
- **Rate limiting:** of the libraries that fetch for unknown `kid`s, PyJWT and jose (30 s cooldown) and aws-jwt-verify (10 s penalty box) fetched once for 20 forged tokens. jwks-rsa (whose `rateLimit` option is off by default) and google-auth (no cache) fetched 20 times. Each forged token costs the OP a JWK Set request.

## Accept header and unknown keys (24 December 2026)

Added for draft-campbell-accept-jwks-00, which proposes that a consumer send `Accept: application/jwks+json` to signal that it ignores keys it cannot use, so an OP can serve AKP keys only to those consumers. `accept_probe.py` runs each library with its default options and a fresh cache per step, records the `Accept` header it sends when it fetches the JWK Set, and checks whether it still verifies an RS256 token signed by key k1 when the set lists another key ahead of k1. This is test T1 of the main suite run against real libraries. Results: `results/accept-probe.json`.

| Library | Version | `Accept` sent | AKP (ML-DSA-44) key first | Unregistered `kty` first | RSA key with unknown `alg` first | EC key on unregistered `crv` first |
|---|---|---|---|---|---|---|
| PyJWT `PyJWKClient` | 2.15.0 | none | Accepted | Accepted | Accepted | Accepted |
| google-auth `id_token.verify_token` | 2.63.7 | `*/*` | Accepted | Accepted | Accepted | Accepted |
| jose `createRemoteJWKSet` | 6.3.1 | `application/json, application/jwk-set+json` | Accepted | Accepted | Accepted | Accepted |
| jwks-rsa | 4.1.0 | none | Accepted | Accepted | Accepted | Accepted |
| aws-jwt-verify `JwtVerifier` | 5.2.1 | none | Accepted | Accepted | Accepted | Accepted |
| cryptojwt `KeyJar` | 1.11.0 | `*/*` | Accepted | Accepted | Accepted | Accepted |

- Only jose sends the RFC 7517 media type `application/jwk-set+json`. Three libraries send no `Accept` header and two send the `requests` default `*/*`.
- With their default options, all six skip the unusable key and verify the token with k1. None of them is one of the brittle consumers the draft describes; those are outside this sample (wrapping frameworks, and Go, Java and .NET libraries, which were not run).
- The AKP key uses the RFC 9964 shape with random public-key bytes. The libraries do not need to parse it to pass, only to skip it.

## Limits

- Default options only. Frameworks that wrap these libraries may configure them differently. cryptojwt was tested at the `KeyJar` level, not through idpy-oidc.
- The clock is shifted inside the driver process. The withheld finding was confirmed on the real clock, with no shift.
- Go, Java and .NET libraries were not run: their module registries could not be reached from the test environment.
- RS256 keys only. The mock OP serves plain HTTP; aws-jwt-verify, which fetches only over HTTPS, was run against a TLS endpoint with a test certificate.

## Running it

```
cd survey
pip install -r requirements.txt
npm install
python survey.py                # all libraries, or name one: python survey.py "jose (createRemoteJWKSet)"
python summarize.py results/*.json
```
