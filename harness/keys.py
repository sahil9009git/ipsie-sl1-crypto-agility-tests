"""Signing keys for the mock OP.

Each key carries its kid and alg, and can export its public JWK. The
algorithms are the ones the IPSIE Common Requirements profile allows
(PS256, ES256, EdDSA).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

SUPPORTED_ALGS = ("ES256", "PS256", "EdDSA")

VECTORS = Path(__file__).parent / "vectors"


@dataclass
class SigningKey:
    kid: str
    alg: str
    private_key: Any

    def public_jwk(self) -> dict[str, Any]:
        public = self.private_key.public_key()
        if self.alg == "ES256":
            jwk = ECAlgorithm.to_jwk(public, as_dict=True)
        elif self.alg == "PS256":
            jwk = RSAAlgorithm.to_jwk(public, as_dict=True)
        elif self.alg == "EdDSA":
            jwk = OKPAlgorithm.to_jwk(public, as_dict=True)
        else:
            raise ValueError(f"unsupported alg {self.alg}")
        jwk.update({"kid": self.kid, "alg": self.alg, "use": "sig"})
        return jwk

    def sign(self, claims: dict[str, Any], kid: str | None = None) -> str:
        """Sign claims as a JWS. kid overrides the key's own kid, which lets a
        test send tokens that name keys the OP never published."""
        return jwt.encode(
            claims, self.private_key, algorithm=self.alg,
            headers={"kid": kid or self.kid},
        )


def generate(alg: str, kid: str) -> SigningKey:
    if alg == "ES256":
        private_key = ec.generate_private_key(ec.SECP256R1())
    elif alg == "PS256":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif alg == "EdDSA":
        private_key = ed25519.Ed25519PrivateKey.generate()
    else:
        raise ValueError(f"unsupported alg {alg}")
    return SigningKey(kid=kid, alg=alg, private_key=private_key)


@dataclass
class PublishedOnlyKey:
    """A public JWK the mock OP lists in its JWK Set but never signs with.

    T1 uses it for key types an RP may not support yet: an RFC 9964
    ML-DSA-44 key (kty AKP) and a key type that is not registered at all.
    MockOP.add_key accepts it like a SigningKey, and keeps the order in
    which keys were added, so a test can list it before a key the RP can
    use."""

    kid: str
    alg: str
    jwk: dict[str, Any]

    def public_jwk(self) -> dict[str, Any]:
        return {**self.jwk, "kid": self.kid}

    def sign(self, claims: dict[str, Any], kid: str | None = None) -> str:
        raise ValueError(f"{self.kid} is a published-only key ({self.alg})")


def ml_dsa_44_key(kid: str) -> PublishedOnlyKey:
    """An RFC 9964 ML-DSA-44 public key (kty AKP, alg ML-DSA-44), read from
    harness/vectors/ml-dsa-44-public.jwk.json."""
    jwk = json.loads((VECTORS / "ml-dsa-44-public.jwk.json").read_text())
    return PublishedOnlyKey(kid=kid, alg=jwk["alg"], jwk=jwk)


def unregistered_kty_key(kid: str) -> PublishedOnlyKey:
    """A key whose kty is not in the IANA JSON Web Key Types registry,
    standing in for whatever key type comes after AKP."""
    jwk = {"kty": "urn:example:future-kty", "alg": "urn:example:future-alg",
           "use": "sig", "pub": "AAECAwQFBgcICQoLDA0ODw"}
    return PublishedOnlyKey(kid=kid, alg=jwk["alg"], jwk=jwk)
