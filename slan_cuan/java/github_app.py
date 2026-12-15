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

import time

import httpx
import jwt

GITHUB_API_URL = "https://api.github.com"
_API_VERSION = "2022-11-28"
# GitHub rejects JWTs valid for more than 10 minutes; backdate iat for clock skew.
_JWT_BACKDATE_SECONDS = 60
_JWT_LIFETIME_SECONDS = 540
_TIMEOUT = 30.0


class GitHubAppError(Exception):
    """Raised when an installation token can't be obtained."""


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


def _error(action: str, response: httpx.Response) -> GitHubAppError:
    try:
        message = response.json().get("message", "")
    except ValueError:
        message = ""
    return GitHubAppError(
        f"GitHub App: {action} failed with HTTP {response.status_code}"
        + (f": {message}" if message else "")
    )


def installation_token(
    app_id: str,
    private_key: str,
    repo: str,
    *,
    api_url: str = GITHUB_API_URL,
    transport: httpx.BaseTransport | None = None,
) -> str:
    """Return an installation access token for ``repo`` (``owner/name``).

    Looks up the App's installation on the repository, then requests a token
    limited to that repository with ``contents: write``.

    Args:
        app_id: The App's numeric ID.
        private_key: The App's PEM-encoded RSA private key.
        repo: Target repository in ``owner/name`` form.
        api_url: GitHub REST API base URL.
        transport: Optional httpx transport (for tests).

    Raises:
        GitHubAppError: If the App isn't installed on the repository, lacks
            access, or GitHub returns an error.

    """
    owner, _, name = repo.partition("/")
    headers = {
        "Authorization": f"Bearer {app_jwt(app_id, private_key)}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": _API_VERSION,
    }
    with httpx.Client(
        base_url=api_url, headers=headers, timeout=_TIMEOUT, transport=transport
    ) as client:
        try:
            found = client.get(f"/repos/{owner}/{name}/installation")
            if found.status_code == 404:
                raise GitHubAppError(
                    f"GitHub App {app_id} is not installed on {repo} (or the "
                    "App ID and private key don't match)."
                )
            if found.status_code != 200:
                raise _error(f"looking up the installation on {repo}", found)
            installation_id = found.json()["id"]
            created = client.post(
                f"/app/installations/{installation_id}/access_tokens",
                json={
                    "repositories": [name],
                    "permissions": {"contents": "write"},
                },
            )
        except httpx.HTTPError as e:
            raise GitHubAppError(
                f"GitHub App: request to {api_url} failed ({type(e).__name__})"
            ) from e
        if created.status_code != 201:
            raise _error(f"creating an installation token for {repo}", created)
        token = created.json().get("token")
        if not token:
            raise GitHubAppError("GitHub App: token response had no token")
        return token
