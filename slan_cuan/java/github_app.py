"""GitHub App installation tokens for the OSV repository push.

A GitHub App authenticates with a short-lived JWT signed by its private key,
exchanges it for an installation access token (valid for one hour), and the
git push then uses that token exactly like a personal access token
(username ``x-access-token``). The token is requested right before the push,
scoped to the single target repository with ``contents: write``, so nothing
long-lived is stored and the token can't reach other repositories.

Nothing secret is logged: errors carry the HTTP status and GitHub's message,
never the JWT, the private key or the token.
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable

import click
import httpx
import jwt

GITHUB_API_URL = "https://api.github.com"
_API_VERSION = "2022-11-28"
# GitHub rejects JWTs valid for more than 10 minutes; backdate iat for clock skew.
_JWT_BACKDATE_SECONDS = 60
_JWT_LIFETIME_SECONDS = 540
_TIMEOUT = 30.0
# Transient GitHub failures are retried; anything else (404, 401, 403, ...) fails
# at once, since retrying can't fix a wrong key or a missing installation.
_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
_DEFAULT_MAX_ATTEMPTS = 3
_DEFAULT_RETRY_BASE_DELAY = 2.0


class GitHubAppError(Exception):
    """Raised when an installation token can't be obtained."""


class _RetryableGitHubAppError(GitHubAppError):
    """A transient failure (5xx, 429, network) worth retrying."""


def app_jwt(app_id: str, private_key: str, now: float | None = None) -> str:
    """Return a JWT that authenticates as the GitHub App.

    Args:
        app_id: The App's numeric ID (or client ID).
        private_key: The App's PEM-encoded RSA private key.
        now: Current time as a Unix timestamp (for tests).

    Raises:
        GitHubAppError: If the private key can't be used to sign.

    """
    issued = int(now if now is not None else time.time())
    payload = {
        "iat": issued - _JWT_BACKDATE_SECONDS,
        "exp": issued + _JWT_LIFETIME_SECONDS,
        "iss": str(app_id),
    }
    try:
        return jwt.encode(payload, private_key, algorithm="RS256")
    except (ValueError, TypeError, jwt.PyJWTError) as e:
        raise GitHubAppError(
            f"GitHub App private key could not be used to sign a JWT "
            f"({type(e).__name__}); check that it is the App's PEM key."
        ) from e


def _json_object(response: httpx.Response, action: str) -> dict:
    try:
        data = response.json()
    except ValueError as e:
        raise GitHubAppError(f"GitHub App: {action} returned invalid JSON") from e
    if not isinstance(data, dict):
        raise GitHubAppError(f"GitHub App: {action} returned unexpected JSON")
    return data


def _check(response: httpx.Response, action: str, expected: int) -> None:
    if response.status_code == expected:
        return
    try:
        message = response.json().get("message", "")
    except (ValueError, AttributeError):
        message = ""
    text = f"GitHub App: {action} failed with HTTP {response.status_code}" + (
        f": {message}" if message else ""
    )
    if response.status_code in _RETRY_STATUSES:
        raise _RetryableGitHubAppError(text)
    raise GitHubAppError(text)


def _request(
    client: httpx.Client, method: str, url: str, api_url: str, **kwargs
) -> httpx.Response:
    try:
        return client.request(method, url, **kwargs)
    except httpx.HTTPError as e:
        raise _RetryableGitHubAppError(
            f"GitHub App: request to {api_url} failed ({type(e).__name__})"
        ) from e


def _mint_once(
    app_id: str,
    private_key: str,
    repo: str,
    api_url: str,
    transport: httpx.BaseTransport | None,
) -> str:
    owner, _, name = repo.partition("/")
    headers = {
        "Authorization": f"Bearer {app_jwt(app_id, private_key)}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": _API_VERSION,
    }
    with httpx.Client(
        base_url=api_url, headers=headers, timeout=_TIMEOUT, transport=transport
    ) as client:
        found = _request(
            client, "GET", f"/repos/{owner}/{name}/installation", api_url
        )
        if found.status_code == 404:
            raise GitHubAppError(
                f"GitHub App {app_id} is not installed on {repo} (or the "
                "App ID and private key don't match)."
            )
        lookup = f"looking up the installation on {repo}"
        _check(found, lookup, 200)
        installation_id = _json_object(found, lookup).get("id")
        if not installation_id:
            raise GitHubAppError(
                f"GitHub App: {lookup} returned no installation id"
            )
        created = _request(
            client,
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            api_url,
            json={"repositories": [name], "permissions": {"contents": "write"}},
        )
        creating = f"creating an installation token for {repo}"
        _check(created, creating, 201)
        token = _json_object(created, creating).get("token")
        if not token:
            raise GitHubAppError("GitHub App: token response had no token")
        return token


def installation_token(
    app_id: str,
    private_key: str,
    repo: str,
    *,
    api_url: str = GITHUB_API_URL,
    transport: httpx.BaseTransport | None = None,
    max_attempts: int = _DEFAULT_MAX_ATTEMPTS,
    retry_base_delay: float = _DEFAULT_RETRY_BASE_DELAY,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    """Return an installation access token for ``repo`` (``owner/name``).

    Looks up the App's installation on the repository, then requests a token
    limited to that repository with ``contents: write``. Transient failures
    (HTTP 5xx, 429, network errors) are retried with exponential backoff and
    jitter; other failures are raised at once.

    Args:
        app_id: The App's numeric ID.
        private_key: The App's PEM-encoded RSA private key.
        repo: Target repository in ``owner/name`` form.
        api_url: GitHub REST API base URL.
        transport: Optional httpx transport (for tests).
        max_attempts: Total attempts for transient failures.
        retry_base_delay: Base delay (seconds) for the backoff.
        sleep: Sleep function (for tests).

    Raises:
        GitHubAppError: If the App isn't installed on the repository, lacks
            access, GitHub returns an error or unusable data, or a transient
            failure persists through every attempt.

    """
    for attempt in range(max_attempts):
        try:
            return _mint_once(app_id, private_key, repo, api_url, transport)
        except _RetryableGitHubAppError as e:
            if attempt == max_attempts - 1:
                raise GitHubAppError(
                    f"{e} (after {max_attempts} attempts)"
                ) from e
            delay = retry_base_delay * 2**attempt + random.uniform(0, 1)  # noqa: S311
            click.echo(
                f"{e}; retrying in {delay:.1f}s "
                f"(attempt {attempt + 1}/{max_attempts})",
                err=True,
            )
            sleep(delay)
    raise AssertionError("unreachable")
