"""OSIDB proxy configuration and transport coverage."""

from unittest.mock import patch

import click
import pytest
import requests

from slan_cuan.cli import main
from slan_cuan.tasks.generate_security_metadata import (
    _build_osidb_client,
    _get_osidb_auth_token,
)

PROXY = "http://squid.example.com:3128"


@pytest.mark.parametrize("proxy", [None, "", PROXY])
@pytest.mark.parametrize("no_proxy", ["*", ""])
def test_token_request_proxy_and_tls(monkeypatch, proxy, no_proxy):
    """Explicit OSIDB routing wins over NO_PROXY and other HTTPS proxies."""
    monkeypatch.setenv("NO_PROXY", no_proxy)
    monkeypatch.setenv("no_proxy", no_proxy)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://unrelated.example.com:8080")
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)
    response = requests.Response()
    response.status_code = 200
    response._content = b'{"access":"jwt"}'
    with (
        patch("requests.Session.send", return_value=response) as send,
        patch("requests_gssapi.HTTPSPNEGOAuth", return_value=lambda r: r),
        patch("krbticket.KrbTicket.init") as kinit,
    ):
        assert (
            _get_osidb_auth_token(
                "https://osidb.example.com", "user@REALM", "keytab", proxy=proxy
            )
            == "jwt"
        )
    expected = proxy or (
        None if no_proxy else "http://unrelated.example.com:8080"
    )
    assert send.call_args.kwargs["proxies"].get("https") == expected
    assert send.call_args.kwargs["verify"] is True
    assert send.call_args.args[0].url == "https://osidb.example.com/auth/token"
    assert kinit.call_args.args == ("user@REALM",)
    assert kinit.call_args.kwargs["keytab"] == "keytab"


@pytest.mark.parametrize(
    ("command_name", "required"),
    [
        ("generate-security-metadata", ["--index-basedir", "index"]),
        (
            "generate-security-metadata-from-snapshot",
            ["--snapshot-path", "snapshot.json"],
        ),
    ],
)
@pytest.mark.parametrize(
    ("env_value", "flag_value", "expected"),
    [
        (None, None, ""),
        (PROXY, None, PROXY),
        (PROXY, "http://override:3128", "http://override:3128"),
    ],
)
def test_proxy_cli_environment_precedence(
    monkeypatch, tmp_path, command_name, required, env_value, flag_value, expected
):
    """Both commands accept the shared setting with CLI precedence."""
    if env_value is None:
        monkeypatch.delenv("SLAN_CUAN_OSIDB_PROXY", raising=False)
    else:
        monkeypatch.setenv("SLAN_CUAN_OSIDB_PROXY", env_value)
    args = [
        *required,
        "--workdir",
        str(tmp_path),
        "--output-dir",
        str(tmp_path / "out"),
    ]
    if flag_value is not None:
        args += ["--osidb-proxy", flag_value]
    with click.Context(main, **main.context_settings) as parent:
        with main.commands[command_name].make_context(
            command_name, args, parent=parent
        ) as ctx:
            assert ctx.params["osidb_proxy"] == expected


@pytest.mark.parametrize("proxy", [None, "", PROXY])
def test_snapshot_client_uses_same_proxy_for_authentication_and_api(
    tmp_path, proxy
):
    """The snapshot client's token and later requests share the same route."""
    keytab = tmp_path / "keytab"
    keytab.write_text("keytab")
    with (
        patch(
            "slan_cuan.tasks.generate_security_metadata._get_osidb_auth_token",
            return_value="jwt",
        ) as token,
        patch("fath_cuan.osidb.OsidbClient") as client,
    ):
        _build_osidb_client(
            "https://osidb.example.com/api/v1",
            str(keytab),
            "principal",
            proxy=proxy,
        )
    assert token.call_args.kwargs["proxy"] == proxy
    assert client.call_args.kwargs.get("proxy") == (proxy or None)
