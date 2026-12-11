"""A mock OpenID Provider served over HTTP on localhost.

The mock OP serves discovery metadata, a JWK Set whose Cache-Control
header the test sets, and an RFC 7592 client configuration endpoint. It
logs every JWK Set fetch with the time on the shared clock, so a test can
see when the RP under test went back to the OP.

It also serves as the reference OP for T4: an OP that lets a Relying Party
change its ID Token signing algorithm without re-registering.
"""

from __future__ import annotations

import json
import secrets
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .keys import SUPPORTED_ALGS, SigningKey

ID_TOKEN_LIFETIME = 300


@dataclass
class Client:
    client_id: str
    id_token_signed_response_alg: str
    registration_access_token: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_metadata(self, registration_client_uri: str) -> dict[str, Any]:
        return {
            **self.metadata,
            "client_id": self.client_id,
            "id_token_signed_response_alg": self.id_token_signed_response_alg,
            "registration_client_uri": registration_client_uri,
        }


class MockOP:
    """An OP whose keys, cache headers and clients the test controls."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self.clock = clock
        self.all_keys: dict[str, SigningKey] = {}
        self.published: list[str] = []
        self.cache_control: str | None = None
        self.jwks_fetches: list[float] = []
        self.clients: dict[str, Client] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # Lifecycle

    def start(self) -> "MockOP":
        op = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:  # keep test output quiet
                pass

            def _send(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                status, body, headers = op._handle("GET", self.path, self.headers, None)
                self._send(status, body, headers)

            def do_PUT(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                status, body, headers = op._handle("PUT", self.path, self.headers, raw)
                self._send(status, body, headers)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()

    @property
    def issuer(self) -> str:
        assert self._server, "start() the OP first"
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    # Keys

    def add_key(self, key: SigningKey, publish: bool = True) -> None:
        self.all_keys[key.kid] = key
        if publish and key.kid not in self.published:
            self.published.append(key.kid)

    def withdraw(self, kid: str) -> None:
        """Remove a key from the JWK Set. The OP still holds the private key,
        which stands in for an attacker who has it after a compromise."""
        self.published.remove(kid)

    def jwks(self) -> dict[str, Any]:
        return {"keys": [self.all_keys[kid].public_jwk() for kid in self.published]}

    # Clients

    def register(self, client_id: str, alg: str) -> Client:
        client = Client(
            client_id=client_id,
            id_token_signed_response_alg=alg,
            registration_access_token=secrets.token_urlsafe(24),
            metadata={"redirect_uris": [f"https://rp.example/{client_id}/cb"]},
        )
        self.clients[client_id] = client
        return client

    def admin_set_alg(self, client_id: str, alg: str) -> None:
        """Administrative configuration route for SL1 item 4."""
        if alg not in self.supported_algs():
            raise ValueError(f"{alg} is not supported")
        self.clients[client_id].id_token_signed_response_alg = alg

    def registration_client_uri(self, client_id: str) -> str:
        return f"{self.issuer}/register/{client_id}"

    def supported_algs(self) -> list[str]:
        return sorted({self.all_keys[kid].alg for kid in self.published} & set(SUPPORTED_ALGS))

    # ID Tokens

    def issue_id_token(self, client_id: str, kid: str | None = None) -> str:
        """Sign an ID Token for a client. Without kid, the OP uses the first
        published key for the client's registered algorithm."""
        client = self.clients[client_id]
        if kid is None:
            alg = client.id_token_signed_response_alg
            candidates = [k for k in self.published if self.all_keys[k].alg == alg]
            if not candidates:
                raise ValueError(f"no published key for {alg}")
            kid = candidates[0]
        return self.all_keys[kid].sign(self.id_token_claims(client_id))

    def id_token_claims(self, client_id: str) -> dict[str, Any]:
        now = int(self.clock())
        return {
            "iss": self.issuer,
            "sub": "user-1",
            "aud": client_id,
            "iat": now,
            "exp": now + ID_TOKEN_LIFETIME,
        }

    # HTTP

    def _handle(self, method: str, path: str, headers: Any, raw: bytes | None):
        if method == "GET" and path == "/.well-known/openid-configuration":
            return 200, {
                "issuer": self.issuer,
                "jwks_uri": f"{self.issuer}/jwks",
                "id_token_signing_alg_values_supported": self.supported_algs(),
            }, self._cache_headers()
        if method == "GET" and path == "/jwks":
            self.jwks_fetches.append(self.clock())
            return 200, self.jwks(), self._cache_headers()
        if path.startswith("/register/"):
            return self._client_configuration(method, path.split("/", 2)[2], headers, raw)
        return 404, {"error": "not_found"}, {}

    def _cache_headers(self) -> dict[str, str]:
        return {"Cache-Control": self.cache_control} if self.cache_control else {}

    def _client_configuration(self, method: str, client_id: str, headers: Any, raw: bytes | None):
        """RFC 7592 client configuration endpoint (read and update)."""
        client = self.clients.get(client_id)
        auth = headers.get("Authorization", "")
        if client is None or auth != f"Bearer {client.registration_access_token}":
            return 401, {"error": "invalid_token"}, {"WWW-Authenticate": 'Bearer error="invalid_token"'}
        uri = self.registration_client_uri(client_id)
        if method == "GET":
            return 200, client.as_metadata(uri), {}
        try:
            update = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return 400, {"error": "invalid_client_metadata"}, {}
        if update.get("client_id") != client_id:
            return 400, {"error": "invalid_client_metadata",
                         "error_description": "client_id must match"}, {}
        alg = update.get("id_token_signed_response_alg", client.id_token_signed_response_alg)
        if alg not in self.supported_algs():
            return 400, {"error": "invalid_client_metadata",
                         "error_description": f"{alg} is not supported"}, {}
        client.id_token_signed_response_alg = alg
        client.metadata = {k: v for k, v in update.items()
                           if k not in ("client_id", "id_token_signed_response_alg",
                                        "registration_client_uri")}
        return 200, client.as_metadata(uri), {}
