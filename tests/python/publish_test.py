"""Tests for slan_cuan/python/publish.py — python-validated orphan→associate."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner, Result

from slan_cuan.models import GlobalContext
from slan_cuan.pulp.models import (
    ModifyResult,
    PythonContentRow,
    PythonRepositoryState,
)
from slan_cuan.python.publish import PythonBuildOutput, publish


def _ctx(**overrides: object) -> GlobalContext:
    base: dict[str, object] = {
        "verbose": False,
        "dry_run": False,
        "ca_cert": None,
        "tekton_results_dir": None,
    }
    base.update(overrides)  # type: ignore[arg-type]
    return GlobalContext(**base)  # type: ignore[arg-type]


_ATTESTATION = {
    "version": 1,
    "verification_material": None,
    "envelope": {"statement": "c3RtdA==", "signature": "c2ln"},
}


def _attest(dist: Path) -> None:
    """Write the PEP 740 sidecar rh-sign-python-wheels produces."""
    dist.with_name(dist.name + ".attestation").write_text(
        json.dumps(_ATTESTATION)
    )


class FakePythonClient:
    """In-memory stand-in for ``PulpPythonClient`` (one repository).

    ``units`` maps filename -> list of (pulp_href, sha256) held by the
    repository's latest version. ``stage`` records an orphan upload and
    ``associate`` adds staged orphans, mimicking upload + modify.
    """

    def __init__(
        self, units: dict[str, list[tuple[str, str]]] | None = None
    ) -> None:
        """Start with the given repository content."""
        self.units = {k: list(v) for k, v in (units or {}).items()}
        self.staged: dict[str, tuple[str, str]] = {}
        self.modify_calls: list[tuple[str, list[str], list[str]]] = []

    def __enter__(self) -> FakePythonClient:
        """Enter the context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Exit the context manager."""
        return None

    def get_repository(self, name: str) -> PythonRepositoryState:
        """Return a fixed repository state."""
        return PythonRepositoryState(
            pulp_href="/repos/py/1/",
            latest_version_href="/repos/py/1/versions/1/",
        )

    def find_by_filename(
        self, filename: str, repository_version_href: str
    ) -> list[PythonContentRow]:
        """Return units held by the fake repository."""
        return [
            PythonContentRow(h, filename, sha)
            for h, sha in self.units.get(filename, [])
        ]

    # --- helpers for the mocked hosted-pulp CLI calls ---
    def stage(
        self,
        file_path: Path,
        config: object = None,
        sha256: str | None = None,
        **_: object,
    ) -> str:
        """Record an orphan upload and return its href."""
        href = f"/content/new/{file_path.name}/"
        digest = sha256 or hashlib.sha256(file_path.read_bytes()).hexdigest()
        self.staged[href] = (file_path.name, digest)
        return href

    def associate(
        self, repo: str, hrefs: list[str], config: object, **_: object
    ) -> dict[str, object]:
        """Mimic the CLI add-only modify."""
        self.modify_calls.append((repo, list(hrefs), []))
        for href in hrefs:
            name, digest = self.staged[href]
            self.units.setdefault(name, []).append((href, digest))
        return {"repository_version": "2"}

    def modify_repository(
        self,
        repository_href: str,
        content_unit_hrefs: list[str],
        *,
        remove_content_unit_hrefs: list[str] | None = None,
    ) -> ModifyResult:
        """Mimic the REST add + remove modify."""
        remove = list(remove_content_unit_hrefs or [])
        self.modify_calls.append(
            (repository_href, list(content_unit_hrefs), remove)
        )
        for name in list(self.units):
            self.units[name] = [u for u in self.units[name] if u[0] not in remove]
        for href in content_unit_hrefs:
            name, digest = self.staged[href]
            self.units.setdefault(name, []).append((href, digest))
        return ModifyResult(
            "/tasks/1/", "completed", "/versions/2/", len(content_unit_hrefs)
        )


@pytest.fixture
def fake_pulp() -> FakePythonClient:
    """Patch ``PulpPythonClient`` with an empty in-memory repository."""
    fake = FakePythonClient()
    with patch("slan_cuan.python.publish.PulpPythonClient", return_value=fake):
        yield fake


def test_missing_required(tmp_path: Path) -> None:
    """Missing required flags exits non-zero."""
    runner = CliRunner()
    result = runner.invoke(publish, [], obj=_ctx())
    assert result.exit_code != 0
    assert (
        "Missing option" in result.output or "required" in result.output.lower()
    )


def test_dry_run_no_upload(tmp_path: Path) -> None:
    """Dry-run discovers but does not call pulp CLI."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    runner = CliRunner()
    result = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
        ],
        obj=_ctx(dry_run=True),
    )
    assert result.exit_code == 0, result.output
    assert "dry-run" in result.output.lower()
    assert "Distribution: my-py-repo" in result.output


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_happy_path_single_artifact(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Single wheel uploads as orphan then one modify."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    whl = files_dir / "pkg-1.0-py3-none-any.whl"
    whl.write_text("wheel-bytes")
    _attest(whl)
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    runner = CliRunner()
    result = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
        ],
        obj=_ctx(),
    )
    assert result.exit_code == 0, result.output
    assert "Artifacts uploaded: 1" in result.output
    assert (files_dir / "publish-result.json").is_file()
    assert len(fake_pulp.modify_calls) == 1
    hrefs = fake_pulp.modify_calls[0][1]
    assert "/content/new/pkg-1.0-py3-none-any.whl/" in hrefs


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_missing_file_skipped(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path
) -> None:
    """Missing file after discovery is WARN+skip, modify not called."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    whl = files_dir / "pkg-1.0-py3-none-any.whl"
    whl.write_text("x")
    build = PythonBuildOutput.from_files_dir(files_dir)
    assert len(build.artifacts) == 1
    # Delete underlying file after discovery to hit the missing-file branch
    whl.unlink()
    from slan_cuan.pulp.models import PulpConfig
    from slan_cuan.python.publish import _upload_to_pulp_via_cli

    config = PulpConfig(
        base_url="https://pulp.example.com",
        verify_ssl=True,
        domain="lightwell",
        auth_type="tbr",
        username="u",
        password="p",
    )
    ctx = _ctx()
    mock_up.return_value = "/pulp/api/v3/content/python/packages/1/"
    mock_mod.return_value = {}
    # With allow_empty, all-missing still returns zero-upload result
    result, uploaded, skipped = _upload_to_pulp_via_cli(
        ctx,
        config,
        build,
        "https://pulp.example.com",
        "my-py-repo",
        {"source_image": "unknown"},
        1,
        allow_empty=True,
    )
    assert uploaded == 0
    assert skipped == 1
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    # Without allow_empty, same all-missing should fail closed
    with pytest.raises(Exception, match="No Python distributions found"):
        _upload_to_pulp_via_cli(
            ctx,
            config,
            build,
            "https://pulp.example.com",
            "my-py-repo",
            {"source_image": "unknown"},
            1,
        )


def test_chains_provenance_skipped(tmp_path: Path) -> None:
    """chains-provenance/ is not an artifact."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "chains-provenance").mkdir()
    (files_dir / "chains-provenance" / "att.json").write_text("{}")
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    build = PythonBuildOutput.from_files_dir(files_dir)
    assert len(build.artifacts) == 1
    assert build.artifacts[0].relative_path == "pkg-1.0-py3-none-any.whl"


def test_verbose_lists_artifacts(tmp_path: Path) -> None:
    """Verbose prints discovered artifacts."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    runner = CliRunner()
    result = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
        ],
        obj=_ctx(verbose=True, dry_run=True),
    )
    assert result.exit_code == 0, result.output
    assert "Discovered" in result.output or "Artifacts:" in result.output


def test_checksum_failure_raises(tmp_path: Path) -> None:
    """Unreadable distribution fails closed (no partial publish)."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    whl = files_dir / "pkg-1.0-py3-none-any.whl"
    whl.write_text("wheel")
    # Make checksum fail
    with patch(
        "slan_cuan.python.publish.compute_checksum",
        side_effect=OSError("read error"),
    ):
        with pytest.raises(Exception) as exc:
            PythonBuildOutput.from_files_dir(files_dir)
        assert "Failed to checksum" in str(exc.value)


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_503_fails_and_no_modify(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """503 from upload fails the publish and never calls modify."""
    from slan_cuan.pulp.exceptions import PulpError
    from slan_cuan.pulp.models import PulpConfig
    from slan_cuan.python.publish import _upload_to_pulp_via_cli

    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("x")
    _attest(files_dir / "pkg-1.0-py3-none-any.whl")
    build = PythonBuildOutput.from_files_dir(files_dir)
    config = PulpConfig(
        base_url="https://pulp.example.com",
        verify_ssl=True,
        domain="lightwell",
        auth_type="tbr",
        username="u",
        password="p",
    )
    mock_up.side_effect = PulpError("503", status_code=503, response_body="")
    with pytest.raises(Exception, match="503"):
        _upload_to_pulp_via_cli(
            _ctx(),
            config,
            build,
            "https://pulp.example.com",
            "my-py-repo",
            {"source_image": "unknown"},
            1,
        )
    mock_mod.assert_not_called()


def test_empty_fails_without_allow_empty(tmp_path: Path) -> None:
    """Empty files_dir fails unless --allow-empty is passed."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    runner = CliRunner()
    result = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
        ],
        obj=_ctx(),
    )
    assert result.exit_code != 0
    assert "No Python distributions found" in result.output
    # With --allow-empty it succeeds
    result2 = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
            "--allow-empty",
        ],
        obj=_ctx(),
    )
    assert result2.exit_code == 0, result2.output


def test_env_var_fallback(tmp_path: Path) -> None:
    """Pulp URL can be provided via SLAN_CUAN env var."""
    import os

    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    runner = CliRunner()
    env = {
        "SLAN_CUAN_PYTHON_PUBLISH_PULP_URL": "https://pulp.example.com",
        "SLAN_CUAN_PYTHON_PUBLISH_PULP_PYTHON_REPOSITORY": "my-py-repo",
        "SLAN_CUAN_PYTHON_PUBLISH_FILES_DIR": str(files_dir),
    }
    with patch.dict(os.environ, env, clear=False):
        result = runner.invoke(publish, [], obj=_ctx(dry_run=True))
        assert result.exit_code == 0, result.output
        assert "Distribution: my-py-repo" in result.output


# --- same filename, content compared by sha256 (LWLP-6439) -------------------

_BASE_ARGS = [
    "--pulp-url",
    "https://pulp.example.com",
    "--pulp-python-repository",
    "my-py-repo",
]
_WHL = "pkg-1.0-py3-none-any.whl"


def _sha(data: bytes) -> str:
    """Return the sha256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _publish(
    files_dir: Path, *extra: str, env: dict[str, str] | None = None
) -> Result:
    """Invoke ``publish`` against ``files_dir``."""
    return CliRunner().invoke(
        publish,
        [*_BASE_ARGS, "--files-dir", str(files_dir), *extra],
        obj=_ctx(),
        env=env,
    )


def _one_wheel(
    tmp_path: Path, data: bytes = b"new build", *, attested: bool = True
) -> Path:
    """Create a files dir holding one wheel with the given bytes."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / _WHL).write_bytes(data)
    if attested:
        _attest(files_dir / _WHL)
    return files_dir


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_identical_existing_content_is_skipped(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Same filename and sha256: nothing uploaded, publish succeeds."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"new build"))]
    result = _publish(_one_wheel(tmp_path))
    assert result.exit_code == 0, result.output
    assert "identical content already in Pulp" in result.output
    assert "Artifacts uploaded: 0" in result.output
    assert "Artifacts skipped: 1" in result.output
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    assert fake_pulp.modify_calls == []


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_different_content_fails_before_any_upload(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """The reported bug: a rebuild with new bytes must not pass silently."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "other-2.0-py3-none-any.whl").write_bytes(b"fresh")
    result = _publish(files_dir)
    assert result.exit_code != 0
    out = result.output
    assert "DIFFERENT content" in out
    assert _sha(b"new build") in out and _sha(b"stale build") in out
    assert "content collision policy 'error'" in out
    assert _WHL in out
    # Fail-fast: even the unrelated new file was not uploaded.
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    assert not (files_dir / "publish-result.json").exists()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_content_collision_policy_replace_swaps_the_stale_unit_atomically(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Replace adds the new unit and removes the old in one modify."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    mock_up.side_effect = fake_pulp.stage
    files_dir = _one_wheel(tmp_path)
    result = _publish(files_dir, "--content-collision-policy", "replace")
    assert result.exit_code == 0, result.output
    assert "Replacing 1 stale content unit(s)" in result.output
    mock_mod.assert_not_called()  # CLI add-only path is not used
    ((repo_href, added, removed),) = fake_pulp.modify_calls
    assert repo_href == "/repos/py/1/"
    assert added == [f"/content/new/{_WHL}/"]
    assert removed == ["/content/old/"]
    assert [sha for _, sha in fake_pulp.units[_WHL]] == [_sha(b"new build")]


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_content_collision_policy_from_env(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Policy via SLAN_CUAN_PYTHON_PUBLISH_CONTENT_COLLISION_POLICY."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    mock_up.side_effect = fake_pulp.stage
    result = _publish(
        _one_wheel(tmp_path),
        env={"SLAN_CUAN_PYTHON_PUBLISH_CONTENT_COLLISION_POLICY": "replace"},
    )
    assert result.exit_code == 0, result.output
    assert fake_pulp.modify_calls[0][2] == ["/content/old/"]


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_only_new_files_are_uploaded_alongside_identical_ones(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Mixed set: the identical wheel is skipped, the new one is published."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"same"))]
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = _one_wheel(tmp_path, b"same")
    (files_dir / "other-2.0-py3-none-any.whl").write_bytes(b"fresh")
    _attest(files_dir / "other-2.0-py3-none-any.whl")
    result = _publish(files_dir)
    assert result.exit_code == 0, result.output
    assert mock_up.call_count == 1
    assert mock_up.call_args[0][0].name == "other-2.0-py3-none-any.whl"
    assert "Artifacts uploaded: 1" in result.output
    assert "Artifacts skipped: 1" in result.output


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_publish_fails_when_pulp_does_not_hold_the_local_bytes(
    mock_up: Mock,
    tmp_path: Path,
    fake_pulp: FakePythonClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A modify that leaves other bytes under the filename is not a success."""
    mock_up.side_effect = fake_pulp.stage

    def wrong_bytes(
        repo_href: str,
        add_content_unit_hrefs: list[str],
        remove_content_unit_hrefs: list[str] | None = None,
    ) -> ModifyResult:
        """Leave someone else's bytes under the filename."""
        fake_pulp.units[_WHL] = [("/content/other/", _sha(b"someone else"))]
        return ModifyResult(
            task_href="/tasks/1/",
            state="completed",
            repository_version="v1",
            content_units_added=1,
        )

    monkeypatch.setattr(fake_pulp, "modify_repository", wrong_bytes)
    files_dir = _one_wheel(tmp_path)
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert "does not hold the local content" in result.output
    assert not (files_dir / "publish-result.json").exists()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_publish_fails_when_the_upload_never_lands(
    mock_up: Mock,
    tmp_path: Path,
    fake_pulp: FakePythonClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An association that adds nothing is detected by the re-read."""
    mock_up.side_effect = fake_pulp.stage
    monkeypatch.setattr(
        fake_pulp,
        "modify_repository",
        lambda *a, **kw: ModifyResult(
            task_href="/tasks/1/",
            state="completed",
            repository_version="v1",
            content_units_added=0,
        ),
    )
    result = _publish(_one_wheel(tmp_path))
    assert result.exit_code != 0
    assert "does not hold the local content" in result.output


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_duplicate_local_filenames_with_different_content_fail(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Two files with one basename but different bytes are ambiguous."""
    files_dir = tmp_path / "files"
    (files_dir / "a").mkdir(parents=True)
    (files_dir / "b").mkdir()
    (files_dir / "a" / _WHL).write_bytes(b"one")
    (files_dir / "b" / _WHL).write_bytes(b"two")
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert "more than once" in result.output
    mock_up.assert_not_called()


def test_dry_run_reports_the_mismatch_policy(tmp_path: Path) -> None:
    """Dry-run states the collision policy for a digest mismatch."""
    files_dir = _one_wheel(tmp_path)
    default = CliRunner().invoke(
        publish,
        [*_BASE_ARGS, "--files-dir", str(files_dir)],
        obj=_ctx(dry_run=True),
    )
    replace = CliRunner().invoke(
        publish,
        [
            *_BASE_ARGS,
            "--files-dir",
            str(files_dir),
            "--content-collision-policy",
            "replace",
        ],
        obj=_ctx(dry_run=True),
    )
    skip = CliRunner().invoke(
        publish,
        [
            *_BASE_ARGS,
            "--files-dir",
            str(files_dir),
            "--content-collision-policy",
            "skip",
        ],
        obj=_ctx(dry_run=True),
    )
    assert "publish fails" in default.output
    assert "stale unit is replaced" in replace.output
    assert "file is skipped" in skip.output


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_attestation_is_passed_as_a_one_item_json_list(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """The sidecar object is wrapped in a list for --attestations."""
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    result = _publish(_one_wheel(tmp_path))
    assert result.exit_code == 0, result.output
    sent = mock_up.call_args.kwargs["attestations"]
    assert json.loads(sent) == [_ATTESTATION]
    assert "\n" not in sent
    assert "Attestations sent with upload: 1 of 1 file(s)" in result.output


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_missing_wheel_attestation_fails_before_any_upload(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """An unsigned wheel stops the publish; even attested ones wait."""
    files_dir = _one_wheel(tmp_path, attested=False)
    (files_dir / "other-2.0-py3-none-any.whl").write_bytes(b"fresh")
    _attest(files_dir / "other-2.0-py3-none-any.whl")
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert "no .attestation sidecar" in result.output
    assert _WHL in result.output
    assert "other-2.0" not in result.output
    assert "Nothing was uploaded" in result.output
    mock_up.assert_not_called()
    mock_mod.assert_not_called()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_allow_missing_attestations_publishes_without_them(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """The opt-out uploads the wheel with no attestation and warns."""
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    result = _publish(
        _one_wheel(tmp_path, attested=False), "--allow-missing-attestations"
    )
    assert result.exit_code == 0, result.output
    assert "publishing without attestations" in result.output
    assert mock_up.call_args.kwargs["attestations"] is None
    assert "Attestations sent with upload: 0 of 1 file(s)" in result.output


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_allow_missing_attestations_from_env(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """The opt-out is SLAN_CUAN_PYTHON_PUBLISH_ALLOW_MISSING_ATTESTATIONS."""
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    result = _publish(
        _one_wheel(tmp_path, attested=False),
        env={"SLAN_CUAN_PYTHON_PUBLISH_ALLOW_MISSING_ATTESTATIONS": "true"},
    )
    assert result.exit_code == 0, result.output


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_sdist_with_attestation_is_attached(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """rh-sign-python-wheels signs sdists too, so theirs is attached."""
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    sdist = files_dir / "pkg-1.0.tar.gz"
    sdist.write_bytes(b"sdist")
    _attest(sdist)
    result = _publish(files_dir)
    assert result.exit_code == 0, result.output
    assert json.loads(mock_up.call_args.kwargs["attestations"]) == [_ATTESTATION]


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_sdist_without_attestation_fails_like_a_wheel(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """An unattested sdist is held to the same requirement as a wheel."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0.tar.gz").write_bytes(b"sdist")
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert "no .attestation sidecar" in result.output
    assert "pkg-1.0.tar.gz" in result.output
    mock_up.assert_not_called()
    mock_mod.assert_not_called()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_identical_wheel_without_attestation_is_not_an_error(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """A skipped wheel is not uploaded, so it needs no attestation."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"new build"))]
    result = _publish(_one_wheel(tmp_path, attested=False))
    assert result.exit_code == 0, result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_replaced_wheel_is_uploaded_with_its_new_attestation(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Replacing content sends the new bytes' attestation."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    mock_up.side_effect = fake_pulp.stage
    result = _publish(
        _one_wheel(tmp_path), "--content-collision-policy", "replace"
    )
    assert result.exit_code == 0, result.output
    assert json.loads(mock_up.call_args.kwargs["attestations"]) == [_ATTESTATION]


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "[1]",
        '"x"',
        # A list of attestations is not the rh-sign-python-wheels contract.
        json.dumps([_ATTESTATION]),
        "{}",
        '{"foo": 1}',
        json.dumps({**_ATTESTATION, "version": 2}),
        json.dumps({"version": 1, "envelope": "not-an-object"}),
    ],
)
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_malformed_attestation_fails(
    mock_up: Mock, body: str, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """A sidecar that is not a PEP 740 attestation object fails up front."""
    files_dir = _one_wheel(tmp_path, attested=False)
    (files_dir / f"{_WHL}.attestation").write_text(body)
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert f"{_WHL}.attestation" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_oversized_attestation_fails_before_any_upload(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """An attestation too big for one argv element is rejected up front."""
    files_dir = _one_wheel(tmp_path, attested=False)
    huge = {**_ATTESTATION, "envelope": {"statement": "x" * (130 * 1024)}}
    (files_dir / f"{_WHL}.attestation").write_text(json.dumps(huge))
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert "too large" in result.output
    mock_up.assert_not_called()


def test_attestation_sidecar_is_not_a_content_unit(tmp_path: Path) -> None:
    """The .attestation file rides along; it is never its own artifact."""
    build = PythonBuildOutput.from_files_dir(_one_wheel(tmp_path))
    assert [a.filename for a in build.artifacts] == [_WHL]


def test_dry_run_reports_attestation_status(tmp_path: Path) -> None:
    """Dry-run marks attested files and states the missing policy."""
    files_dir = _one_wheel(tmp_path)
    (files_dir / "bare-1.0-py3-none-any.whl").write_bytes(b"x")
    result = CliRunner().invoke(
        publish,
        [*_BASE_ARGS, "--files-dir", str(files_dir)],
        obj=_ctx(dry_run=True),
    )
    assert f"{_WHL} (attested)" in result.output
    assert "bare-1.0-py3-none-any.whl (no attestation)" in result.output
    assert "Files without an attestation: publish fails" in result.output


def _roles(dirpath: Path, purls: list[str], extra: list[str]) -> None:
    (dirpath / "publish-roles.json").write_text(
        json.dumps({"purls": purls, "extraPurls": extra})
    )


def _attest_file(path: Path) -> None:
    _attest(path)


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_policy_skips_any_conflicted_file_and_keeps_published(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """`skip` tolerates the mismatch on the primary artifact too."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = _one_wheel(tmp_path)
    (files_dir / "other-2.0-py3-none-any.whl").write_bytes(b"fresh")
    _attest(files_dir / "other-2.0-py3-none-any.whl")

    result = _publish(files_dir, "--content-collision-policy", "skip")

    assert result.exit_code == 0, result.output
    assert "Skipped - collision" in result.output
    assert mock_up.call_count == 1  # only the unrelated new file uploads
    assert fake_pulp.units[_WHL] == [("/content/old/", _sha(b"stale build"))]
    assert fake_pulp.modify_calls[0][2] == []  # no removals
    data = json.loads((files_dir / "publish-result.json").read_text())
    assert data["artifacts_collision_skipped"] == 1


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_transitive_skips_only_extra_purls_conflicts(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Ride-along closure conflicts are tolerated, primary conflicts are not."""
    fake_pulp.units["closure-1.0-py3-none-any.whl"] = [
        ("/content/old/", _sha(b"old closure")),
    ]
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = _one_wheel(tmp_path)  # primary, fresh bytes
    (files_dir / "closure-1.0-py3-none-any.whl").write_bytes(b"new closure")
    _attest(files_dir / "closure-1.0-py3-none-any.whl")
    _roles(
        files_dir,
        ["pkg:pypi/newbuild@1.0"],
        ["pkg:pypi/closure@1.0"],
    )

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code == 0, result.output
    assert "Skipped - collision" in result.output
    assert "closure-1.0-py3-none-any.whl" in result.output
    # the primary was uploaded; the closure was NOT re-uploaded
    assert mock_up.call_count == 1
    assert mock_up.call_args[0][0].name != "closure-1.0-py3-none-any.whl"
    data = json.loads((files_dir / "publish-result.json").read_text())
    assert data["artifacts_collision_skipped"] == 1
    # published repo content for the closure is unchanged
    assert fake_pulp.units["closure-1.0-py3-none-any.whl"] == [
        ("/content/old/", _sha(b"old closure")),
    ]


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_transitive_fails_closed_on_primary_conflict(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """A conflict outside extraPurls aborts the publish before any upload."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    files_dir = _one_wheel(tmp_path)
    _roles(files_dir, ["pkg:pypi/other@1.0"], ["pkg:pypi/closure@1.0"])

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert _WHL in result.output
    assert "skip-transitive" in result.output
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    assert not (files_dir / "publish-result.json").exists()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_transitive_requires_roles_file(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Missing publish-roles.json fails closed before any upload."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    files_dir = _one_wheel(tmp_path)
    # no roles written

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert "publish-roles.json" in result.output
    mock_up.assert_not_called()
    mock_mod.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_unsupported_collision_policy_value_is_rejected(
    mock_up: Mock, tmp_path: Path
) -> None:
    """An unknown collision policy value exits non-zero before doing work."""
    files_dir = _one_wheel(tmp_path)
    result = _publish(files_dir, "--content-collision-policy", "bogus")
    assert result.exit_code != 0
    assert "bogus" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_transitive_skips_conflicted_extra_purl_zip_sdist(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """A conflicted .zip closure sdist is skipped under skip-transitive."""
    fake_pulp.units["closure-1.0.zip"] = [("/content/old/", _sha(b"old"))]
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = _one_wheel(tmp_path)  # fresh primary, uploads fine
    (files_dir / "closure-1.0.zip").write_bytes(b"new closure")
    _attest(files_dir / "closure-1.0.zip")
    _roles(files_dir, ["pkg:pypi/newbuild@1.0"], ["pkg:pypi/closure@1.0"])

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code == 0, result.output
    assert "closure-1.0.zip" in result.output
    data = json.loads((files_dir / "publish-result.json").read_text())
    assert data["artifacts_collision_skipped"] == 1
    assert fake_pulp.units["closure-1.0.zip"] == [("/content/old/", _sha(b"old"))]


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
@pytest.mark.parametrize("suffix", [".tar.bz2", ".tar.xz", ".zip"])
def test_skip_transitive_covers_all_sdist_suffixes(
    mock_up: Mock,
    mock_mod: Mock,
    tmp_path: Path,
    fake_pulp: FakePythonClient,
    suffix: str,
) -> None:
    """Every is_distribution_filename source-archive suffix matches candidates."""
    name = f"closure-1.0{suffix}"
    fake_pulp.units[name] = [("/content/old/", _sha(b"old"))]
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = _one_wheel(tmp_path)
    (files_dir / name).write_bytes(b"new closure")
    _attest(files_dir / name)
    _roles(files_dir, ["pkg:pypi/newbuild@1.0"], ["pkg:pypi/closure@1.0"])

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code == 0, result.output
    data = json.loads((files_dir / "publish-result.json").read_text())
    assert data["artifacts_collision_skipped"] == 1


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_transitive_purls_win_over_extra_purls(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """A file matching both purls and extraPurls is treated as primary."""
    fake_pulp.units["closure-1.0-py3-none-any.whl"] = [
        ("/content/old/", _sha(b"old closure")),
    ]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "closure-1.0-py3-none-any.whl").write_bytes(b"new closure")
    _attest(files_dir / "closure-1.0-py3-none-any.whl")
    _roles(
        files_dir,
        ["pkg:pypi/closure@1.0"],
        ["pkg:pypi/closure@1.0"],
    )

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert "closure-1.0-py3-none-any.whl" in result.output
    assert "project coordinates" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_transitive_empty_purls_fail_closed(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """No usable primary candidates: extraPurls conflicts fail closed."""
    fake_pulp.units["closure-1.0-py3-none-any.whl"] = [
        ("/content/old/", _sha(b"old closure")),
    ]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "closure-1.0-py3-none-any.whl").write_bytes(b"new closure")
    _attest(files_dir / "closure-1.0-py3-none-any.whl")
    _roles(files_dir, [], ["pkg:pypi/closure@1.0"])

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert "no usable filename match" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_multiple_pulp_rows_with_identical_match_are_skipped(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """An identical unit among duplicates still counts as identical content."""
    fake_pulp.units[_WHL] = [
        ("/content/new/", _sha(b"new build")),
        ("/content/old/", _sha(b"stale build")),
    ]
    result = _publish(_one_wheel(tmp_path))
    assert result.exit_code == 0, result.output
    assert "identical" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_multiple_nonidentical_rows_fail_closed(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """No local match and several stale units fail closed."""
    fake_pulp.units[_WHL] = [
        ("/content/a/", _sha(b"old a")),
        ("/content/b/", _sha(b"old b")),
    ]
    result = _publish(_one_wheel(tmp_path))
    assert result.exit_code != 0
    assert "multiple content units" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_multiple_nonidentical_rows_with_replace_upload_after_removing_all(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Replace removes every stale unit, then uploads the new one."""
    fake_pulp.units[_WHL] = [
        ("/content/a/", _sha(b"old a")),
        ("/content/b/", _sha(b"old b")),
    ]
    mock_up.side_effect = fake_pulp.stage
    result = _publish(
        _one_wheel(tmp_path), "--content-collision-policy", "replace"
    )
    assert result.exit_code == 0, result.output
    assert sorted(fake_pulp.modify_calls[0][2]) == ["/content/a/", "/content/b/"]
    assert len(fake_pulp.units[_WHL]) == 1
    assert fake_pulp.units[_WHL][0][0] == "/content/new/pkg-1.0-py3-none-any.whl/"


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_multiple_nonidentical_rows_with_skip_fail_closed(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Skip cannot pick between divergent duplicates."""
    fake_pulp.units[_WHL] = [
        ("/content/a/", _sha(b"old a")),
        ("/content/b/", _sha(b"old b")),
    ]
    result = _publish(_one_wheel(tmp_path), "--content-collision-policy", "skip")
    assert result.exit_code != 0
    assert "multiple content units" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_unmappable_extra_purl_fails_closed_with_warning(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """A glob-like version in extraPurls yields no candidates: fail closed."""
    fake_pulp.units["closure-2.1.tar.gz"] = [("/content/old/", _sha(b"old"))]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "closure-2.1.tar.gz").write_bytes(b"new closure")
    _attest(files_dir / "closure-2.1.tar.gz")
    _roles(files_dir, ["pkg:pypi/newbuild@1.0"], ["pkg:pypi/closure@%2A"])

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert "pkg:pypi/closure@%2A" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_collision_skip_count_is_written_as_tekton_result(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """The ARTIFACTS_COLLISION_SKIPPED result reflects the skipped conflicts."""
    fake_pulp.units["closure-1.0-py3-none-any.whl"] = [
        ("/content/old/", _sha(b"old closure")),
    ]
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = _one_wheel(tmp_path)
    (files_dir / "closure-1.0-py3-none-any.whl").write_bytes(b"new closure")
    _attest(files_dir / "closure-1.0-py3-none-any.whl")
    _roles(files_dir, ["pkg:pypi/newbuild@1.0"], ["pkg:pypi/closure@1.0"])
    results_dir = tmp_path / "results"

    result = CliRunner().invoke(
        publish,
        [
            *_BASE_ARGS,
            "--files-dir",
            str(files_dir),
            "--content-collision-policy",
            "skip-transitive",
        ],
        obj=_ctx(tekton_results_dir=results_dir),
    )

    assert result.exit_code == 0, result.output
    assert (results_dir / "ARTIFACTS_COLLISION_SKIPPED").read_text() == "1"


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_skip_transitive_multiple_pulp_rows_fail_closed(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Ambiguity fails closed before the ride-along exemption is considered."""
    fake_pulp.units["closure-1.0-py3-none-any.whl"] = [
        ("/content/a/", _sha(b"a")),
        ("/content/b/", _sha(b"b")),
    ]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "closure-1.0-py3-none-any.whl").write_bytes(b"new closure")
    _attest(files_dir / "closure-1.0-py3-none-any.whl")
    _roles(files_dir, ["pkg:pypi/newbuild@1.0"], ["pkg:pypi/closure@1.0"])

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert "multiple content units" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_pep440_equivalent_extra_purl_cannot_skip_primary(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Spelling variants of one version (1.0-1 vs 1.0.post1) fail closed."""
    fake_pulp.units["demo-1.0.post1-py3-none-any.whl"] = [
        ("/content/old/", _sha(b"old primary")),
    ]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "demo-1.0.post1-py3-none-any.whl").write_bytes(b"new primary")
    _attest(files_dir / "demo-1.0.post1-py3-none-any.whl")
    _roles(
        files_dir,
        ["pkg:pypi/demo@1.0-1"],
        ["pkg:pypi/demo@1.0.post1"],
    )

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert "demo-1.0.post1-py3-none-any.whl" in result.output
    mock_up.assert_not_called()


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_pep440_same_version_primary_extra_overlap_forbids_skip(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """1.0 and 1.0.0 are the same version; any overlap disables the exemption."""
    fake_pulp.units["demo-1.0.0-py3-none-any.whl"] = [
        ("/content/old/", _sha(b"old primary")),
    ]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "demo-1.0.0-py3-none-any.whl").write_bytes(b"new primary")
    _attest(files_dir / "demo-1.0.0-py3-none-any.whl")
    _roles(
        files_dir,
        ["pkg:pypi/demo@1.0"],
        ["pkg:pypi/demo@1.0.0"],
    )

    result = _publish(files_dir, "--content-collision-policy", "skip-transitive")

    assert result.exit_code != 0
    assert "demo-1.0.0-py3-none-any.whl" in result.output
    mock_up.assert_not_called()
