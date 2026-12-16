"""Tests for GitHub App installation tokens (slan_cuan.java.github_app)."""

from __future__ import annotations

import json

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from slan_cuan.java.github_app import GitHubAppError, app_jwt, installation_token

REPO = "example-org/example-osv"


@pytest.fixture(scope="module")
def keypair() -> tuple[str, rsa.RSAPublicKey]:
    """Return a throwaway RSA key (never a real App key)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return pem, key.public_key()


def test_app_jwt_claims_and_signature(keypair) -> None:
    """The JWT is RS256-signed with backdated iat, 9-minute expiry, iss=App ID."""
    pem, public = keypair
    token = app_jwt("4242", pem, now=1_000_000)
    claims = jwt.decode(
        token, public, algorithms=["RS256"], options={"verify_exp": False}
    )
    assert claims == {
        "iat": 1_000_000 - 60,
        "exp": 1_000_000 + 540,
        "iss": "4242",
    }


def test_app_jwt_rejects_a_bad_key() -> None:
    """A key that isn't a PEM private key is a clear error."""
    with pytest.raises(GitHubAppError, match="PEM key"):
        app_jwt("1", "not a key")


def _transport(keypair, seen: list, *, installed=True, create_status=201):
    _, public = keypair

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers["Authorization"]
        assert auth.startswith("Bearer ")
        jwt.decode(auth.removeprefix("Bearer "), public, algorithms=["RS256"])
        seen.append((request.method, request.url.path, request.content))
        if request.url.path == f"/repos/{REPO}/installation":
            if not installed:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json={"id": 77})
        if request.url.path == "/app/installations/77/access_tokens":
            if create_status != 201:
                return httpx.Response(create_status, json={"message": "nope"})
            return httpx.Response(201, json={"token": "ghs_installation"})
        return httpx.Response(500)

    return httpx.MockTransport(handler)


def test_installation_token_is_scoped_to_the_repo(keypair) -> None:
    """The token is requested for the one repository with contents: write."""
    seen: list = []
    token = installation_token(
        "4242", keypair[0], REPO, transport=_transport(keypair, seen)
    )
    assert token == "ghs_installation"
    assert [(m, p) for m, p, _ in seen] == [
        ("GET", f"/repos/{REPO}/installation"),
        ("POST", "/app/installations/77/access_tokens"),
    ]
    assert json.loads(seen[1][2]) == {
        "repositories": ["example-osv"],
        "permissions": {"contents": "write"},
    }


def test_not_installed_is_a_clear_error(keypair) -> None:
    """A 404 on the installation lookup names the App and repository."""
    with pytest.raises(GitHubAppError, match="not installed on example-org"):
        installation_token(
            "4242",
            keypair[0],
            REPO,
            transport=_transport(keypair, [], installed=False),
        )


def test_token_request_failure_carries_status_not_secrets(keypair) -> None:
    """Errors carry the HTTP status and message, never key material."""
    with pytest.raises(GitHubAppError) as err:
        installation_token(
            "4242",
            keypair[0],
            REPO,
            transport=_transport(keypair, [], create_status=403),
        )
    assert "HTTP 403: nope" in str(err.value)
    assert "BEGIN" not in str(err.value)


def _scripted(keypair, responses: list):
    """Return a transport that answers each request with the next scripted reply.

    Each entry is an httpx.Response or an exception instance to raise.
    """
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        reply = responses.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    return httpx.MockTransport(handler), calls


_INSTALLED = httpx.Response(200, json={"id": 77})
_TOKEN = httpx.Response(201, json={"token": "ghs_installation"})


def test_transient_5xx_is_retried_then_succeeds(keypair) -> None:
    """A 503 on the lookup is retried with backoff, then the token is minted."""
    transport, calls = _scripted(
        keypair, [httpx.Response(503), _INSTALLED, _TOKEN]
    )
    sleeps: list[float] = []
    token = installation_token(
        "1", keypair[0], REPO, transport=transport, sleep=sleeps.append
    )
    assert token == "ghs_installation"
    assert len(calls) == 3
    assert len(sleeps) == 1


def test_network_error_is_retried(keypair) -> None:
    """A connection error is transient too."""
    transport, _ = _scripted(
        keypair, [httpx.ConnectError("boom"), _INSTALLED, _TOKEN]
    )
    sleeps: list[float] = []
    assert (
        installation_token(
            "1", keypair[0], REPO, transport=transport, sleep=sleeps.append
        )
        == "ghs_installation"
    )
    assert len(sleeps) == 1


def test_persistent_transient_failure_gives_up(keypair) -> None:
    """After max_attempts transient failures the error names the attempts."""
    transport, calls = _scripted(
        keypair, [httpx.Response(429, json={"message": "slow down"})] * 3
    )
    with pytest.raises(GitHubAppError, match=r"HTTP 429: slow down \(after 3"):
        installation_token(
            "1", keypair[0], REPO, transport=transport, sleep=lambda _: None
        )
    assert len(calls) == 3


def test_non_transient_failure_is_not_retried(keypair) -> None:
    """A 401 (wrong key) fails at once; retrying can't fix it."""
    transport, calls = _scripted(
        keypair, [httpx.Response(401, json={"message": "Bad credentials"})]
    )
    with pytest.raises(GitHubAppError, match="HTTP 401: Bad credentials"):
        installation_token(
            "1", keypair[0], REPO, transport=transport, sleep=lambda _: None
        )
    assert len(calls) == 1


@pytest.mark.parametrize(
    "replies",
    [
        [httpx.Response(200, content=b"not json")],
        [httpx.Response(200, json=["unexpected"])],
        [_INSTALLED, httpx.Response(201, content=b"<html>")],
        [httpx.Response(200, json={})],
    ],
)
def test_unusable_json_is_a_clean_error(keypair, replies) -> None:
    """Garbage in a 200/201 raises GitHubAppError, not KeyError or ValueError."""
    transport, _ = _scripted(keypair, list(replies))
    with pytest.raises(GitHubAppError):
        installation_token(
            "1", keypair[0], REPO, transport=transport, sleep=lambda _: None
        )
