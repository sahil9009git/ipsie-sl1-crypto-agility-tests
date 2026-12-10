# IPSIE SL1 crypto agility tests

Draft conformance tests for the crypto agility requirements proposed for the IPSIE SL1 OpenID Connect profile in openid/ipsie-openid-sl1#16 (https://github.com/openid/ipsie-openid-sl1/issues/16). The tests are written so they can also exercise the Verifier Processing Rules in OSKAN (https://github.com/dickhardt/oskan).

| Test | Requirement | What it checks | Owner |
|---|---|---|---|
| T1 Unknown key type | 1 | A JWK Set lists an RFC 9964 ML-DSA-44 key (kty AKP) before an ES256 key; the RP still accepts an ES256-signed ID Token | Tejaswi Suresh |
| T2 Cache bound | 2 | Once a withdrawn key's maximum cache period has passed, the RP rejects an ID Token signed with it | Sahil Arora |
| T3 Re-fetch on unknown kid | 3 | The RP re-fetches the JWK Set for a newly published kid and accepts the ID Token; re-fetches are rate-limited | Sahil Arora |
| T4 Algorithm change | 4 | Changing the RP's ID Token signing algorithm by configuration or RFC 7592 makes the OP sign the next ID Token with it | Sahil Arora |
| T5 Downgrade | 5 | With the old key still published, the RP rejects an ID Token signed with an algorithm it no longer accepts | Tejaswi Suresh |

## Contributing

Pull requests are welcome from IPSIE working group participants who have signed the OpenID Foundation contribution agreement. Discussion happens on the IPSIE mailing list and in openid/ipsie-openid-sl1#16.
