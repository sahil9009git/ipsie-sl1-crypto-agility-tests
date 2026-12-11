"""Signing keys for the mock OP.

Each key carries its kid and alg, and can export its public JWK. The
algorithms are the ones the IPSIE Common Requirements profile allows
(PS256, ES256, EdDSA).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

SUPPORTED_ALGS = ("ES256", "PS256", "EdDSA")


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
