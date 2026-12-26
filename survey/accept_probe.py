"""Probe what each surveyed library does with draft-campbell-accept-jwks in mind.

For each library, with its default settings and a fresh cache per step:
  1. records the Accept header (and User-Agent) it sends when it fetches the JWK Set;
  2. checks whether it still verifies an RS256 token signed by key k1 when the JWK Set
     lists, ahead of k1:
       P1  only k1 (baseline)
       P2  an ML-DSA-44 public key with kty "AKP" (RFC 9964 shape, random bytes)
       P3  a key with an unregistered kty
       P4  an RSA key with an unknown "alg" value
       P5  an EC key on an unregistered curve

This mirrors test T1 of the IPSIE SL1 crypto agility tests (unknown key type), run
against real libraries instead of the reference RP.
"""
import base64
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import survey  # noqa: E402

HERE = survey.HERE


def b64(nbytes):
    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).rstrip(b"=").decode()


EXTRA = {
    "P1 only k1": [],
    "P2 AKP (ML-DSA-44) key first": [{"kty": "AKP", "alg": "ML-DSA-44", "kid": "pq1", "use": "sig", "pub": b64(1312)}],
    "P3 unregistered kty first": [{"kty": "XYZ", "kid": "x1", "use": "sig", "alg": "XYZ256", "x": b64(32)}],
    "P4 RSA key with unknown alg first": None,  # filled in main(): a real RSA key with alg "RS999"
    "P5 EC key on unregistered curve first": [{"kty": "EC", "crv": "P-999", "kid": "c1", "use": "sig", "alg": "ES999", "x": b64(32), "y": b64(32)}],
}


class RecordingOP(survey.MockOP):
    """MockOP that also records request headers for JWK Set fetches."""

    def __init__(self):
        self.seen = []
        super().__init__()
        op = self
        orig = self.server.RequestHandlerClass

        class R(orig):
            def do_GET(self):
                if self.path in ("/jwks", "/.well-known/jwks.json"):
                    with op._lock:
                        op.seen.append({"accept": self.headers.get("Accept"),
                                        "user_agent": self.headers.get("User-Agent")})
                super().do_GET()

        self.server.RequestHandlerClass = R
        self.tls_server.RequestHandlerClass = R

    def reset(self, keys, cache_control):
        super().reset(keys, cache_control)
        with self._lock:
            self.seen = []


def run(name, cmd, op, k1, extras):
    env = dict(os.environ, JWKS_URL=op.issuer + "/jwks", ISSUER=op.issuer, AUD=survey.AUD)
    if name in survey.HTTPS_ONLY:
        env["JWKS_URL"] = op.tls_base + "/jwks"
        env["NODE_EXTRA_CA_CERTS"] = op.cert_path
    out = {"library": name, "steps": {}}
    tok = op.token(k1)
    for label, extra in extras.items():
        op.reset([], None)
        op.keys = [_Raw(j) for j in extra] + [k1]
        d = survey.Driver(cmd, env)
        out["version"] = d.info.get("version")
        r = d.verify(tok)
        d.close()
        out["steps"][label] = {"accepted": bool(r.get("ok")), "error": r.get("error"),
                               "fetches": len(op.seen), "requests": op.seen[:2]}
    return out


class _Raw:
    def __init__(self, jwk):
        self.jwk = jwk


def main(names):
    op = RecordingOP()
    k1 = survey.Key("k1")
    odd = survey.Key("rsa-odd-alg")
    extras = dict(EXTRA)
    extras["P4 RSA key with unknown alg first"] = [dict(odd.jwk, alg="RS999")]
    results = []
    try:
        for name in names:
            print(f"--- {name}", flush=True)
            try:
                res = run(name, survey.DRIVERS[name], op, k1, extras)
            except Exception as e:  # noqa: BLE001
                res = {"library": name, "error": f"{type(e).__name__}: {e}"}
            print(json.dumps(res, indent=1), flush=True)
            results.append(res)
    finally:
        op.stop()
    return results


if __name__ == "__main__":
    names = sys.argv[1:] or list(survey.DRIVERS)
    res = main(names)
    path = os.path.join(HERE, "results", "accept-probe.json")
    with open(path, "w") as f:
        json.dump(res, f, indent=1)
    print("saved", path)
