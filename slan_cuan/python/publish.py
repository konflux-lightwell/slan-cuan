"""Python publish via ``hosted-pulp`` orphan → associate.

Uploads Python distributions (wheels/sdists) discovered in ``files_dir``
as orphan content, then associates them to the Python repository in one
``python repository modify --wait``. Mirrors ``java/publish.py`` UX but
is CLI-backed via ``slan_cuan.pulp.cli`` (``PULP_BIN``).

Before uploading anything, every filename is checked against the target
repository's latest version. A filename already present is skipped only
when its sha256 matches the local file. When the bytes differ, what
happens is decided by ``--content-collision-policy``:

- ``error`` (default): fail the publish before any upload;
- ``replace``: swap the stale unit out atomically (remove from the
  repository, destroy the holding versions, orphan-clean the stale href,
  re-upload);
- ``skip``: keep the published bytes, skip this build's file with a
  warning (counted and reported);
- ``skip-transitive``: like ``skip`` but only for files whose purl is in
  the build-index ``extraPurls`` (the frozen ride-along closure); any
  other mismatch fails closed. Files whose filename also matches the
  build-index ``purls`` (primary + produced) are always treated as
  primary and fail closed.

Identical content is always skipped regardless of policy. After association the
repository is re-read and must hold exactly the local bytes for the files
that were uploaded, so a green publish never leaves stale content staged.

Discovery uses ``slan_cuan.python.pypi.is_distribution_filename`` so
sidecars (``.asc``, ``.sha256`` etc.) are never separate content units.
``chains-provenance/`` and ``PULP_MANIFEST`` are skipped.

PEP 740 attestations: ``rh-sign-python-wheels`` signs every wheel and sdist
and writes a ``<file>.attestation`` JSON object (exactly one attestation) next
to each. Each one is read, wrapped as a one-item JSON list (the format
``hosted-pulp python content upload --attestations`` takes) and attached when
the file is uploaded. A file without an attestation fails the publish before
any upload unless ``--allow-missing-attestations`` is set. An attestation is
only sent with an upload: a file skipped as identical to existing content
keeps whatever provenance it already has.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import click
from packaging.version import InvalidVersion, Version

from slan_cuan.models import (
    PUBLISH_RESULT_FILENAME,
    PUBLISH_ROLES_FILENAME,
    GlobalContext,
    PublishResult,
)
from slan_cuan.pulp.clients.python import PulpPythonClient
from slan_cuan.pulp.constants import (
    COLLISION_POLICY_REPLACE,
    COLLISION_POLICY_SKIP,
    COLLISION_POLICY_SKIP_TRANSITIVE,
    PYTHON_COLLISION_POLICIES,
)
from slan_cuan.pulp.exceptions import PulpError
from slan_cuan.pulp.models import PulpConfig, PythonRepositoryState
from slan_cuan.pulp.policy import collision_policy_option
from slan_cuan.python.pypi import (
    is_distribution_filename,
    matches_distribution_filename,
    parse_pypi_purl,
    purl_is_supported,
)
from slan_cuan.snapshot import snapshot_component_images
from slan_cuan.utils import safe_json_load, write_tekton_result
from slan_cuan.utils.checksum import compute_checksum

DEFAULT_UPLOAD_WORKERS = 4
ATTESTATION_SUFFIX = ".attestation"
# Linux MAX_ARG_STRLEN is 128 KiB per argv element; leave room for the flag.
_MAX_INLINE_ATTESTATION_BYTES = 120 * 1024


@dataclass(frozen=True)
class PythonArtifact:
    """A single uploadable Python distribution."""

    relative_path: str
    file_path: Path
    sha256: str
    is_distribution: bool
    # Compact JSON list holding the file's PEP 740 attestation, if any.
    attestations: str | None = None

    @property
    def filename(self) -> str:
        """Pulp identifies a Python distribution by its basename."""
        return self.file_path.name


@dataclass(frozen=True)
class PythonBuildOutput:
    """Discovered Python artifacts in a ``files_dir``."""

    files_dir: Path
    artifacts: tuple[PythonArtifact, ...]

    @classmethod
    def from_files_dir(cls, files_dir: Path) -> PythonBuildOutput:
        """Walk ``files_dir`` and collect distribution files.

        Skips ``chains-provenance/`` and ``PULP_MANIFEST``; only
        ``is_distribution_filename`` files become artifacts. ``sha256``
        is computed via ``compute_checksum``. Files are sorted for
        deterministic ordering.

        """
        artifacts: list[PythonArtifact] = []
        if not files_dir.is_dir():
            return cls(files_dir=files_dir, artifacts=())
        for p in sorted(files_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(files_dir)
            # Skip provenance dir and PULP_MANIFEST
            if rel.parts and rel.parts[0] == "chains-provenance":
                continue
            if p.name == "PULP_MANIFEST":
                continue
            # Only distribution-shaped files are uploadable (sidecars handled
            # by is_distribution_filename).
            if not is_distribution_filename(p.name):
                continue
            # Verify the base file isn't a sidecar of a non-distribution?
            # Already covered: is_distribution_filename handles sidecars.
            try:
                sha256 = compute_checksum(p, "sha256")
            except OSError as e:
                raise click.ClickException(
                    f"Failed to checksum {rel}: {e}"
                ) from e
            artifacts.append(
                PythonArtifact(
                    relative_path=str(rel),
                    file_path=p,
                    sha256=sha256,
                    is_distribution=True,
                    attestations=_load_attestations(p),
                )
            )
        return cls(files_dir=files_dir, artifacts=tuple(artifacts))


def _load_attestations(dist_path: Path) -> str | None:
    """Return the ``<file>.attestation`` sidecar as a compact JSON list.

    ``rh-sign-python-wheels`` writes exactly one PEP 740 attestation object
    per wheel and sdist (a JSON list of several is not part of that
    contract and is rejected); ``hosted-pulp ... --attestations`` takes a
    JSON list, so the object is wrapped in one.

    The list is passed inline on the command line, and Linux caps a single
    argument at 128 KiB, so an oversized attestation is rejected here with a
    clear error instead of failing in ``subprocess`` mid-publish.

    Raises:
        click.ClickException: The sidecar is not a PEP 740 attestation
            object, or is too large to pass inline.

    """
    sidecar = dist_path.with_name(dist_path.name + ATTESTATION_SUFFIX)
    if not sidecar.is_file():
        return None
    try:
        data = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise click.ClickException(
            f"Cannot read attestation {sidecar.name}: {e}"
        ) from e
    if not isinstance(data, dict):
        raise click.ClickException(
            f"Attestation {sidecar.name} must be a JSON object "
            f"(PEP 740 attestation), got {type(data).__name__}"
        )
    envelope = data.get("envelope")
    if data.get("version") != 1 or not isinstance(envelope, dict):
        raise click.ClickException(
            f"Attestation {sidecar.name} is not a PEP 740 attestation: "
            'expected "version": 1 and an "envelope" object'
        )
    payload = json.dumps([data], separators=(",", ":"))
    if len(payload.encode("utf-8")) > _MAX_INLINE_ATTESTATION_BYTES:
        raise click.ClickException(
            f"Attestation {sidecar.name} is too large to pass to hosted-pulp "
            f"inline ({len(payload.encode('utf-8'))} bytes, limit "
            f"{_MAX_INLINE_ATTESTATION_BYTES})"
        )
    return payload


def _pulp_labels_from_snapshot(
    snapshot_path: Path | None,
    files_dir: Path,
) -> dict[str, str]:
    """Build ``pulp_labels`` from snapshot or fallback."""
    labels: dict[str, str] = {}
    if snapshot_path and snapshot_path.is_file():
        try:
            images = snapshot_component_images(snapshot_path)
            if images:
                labels["source_image"] = images[0]
        except Exception:
            pass
        # Also try to pull build_index_digest from filter report if present
        filter_report = files_dir.parent / "filter-report.json"
        if not filter_report.is_file():
            filter_report = files_dir / "filter-report.json"
        if filter_report.is_file():
            data = safe_json_load(filter_report, raise_on_err=False)
            if isinstance(data, dict):
                digest = data.get("consumed_build_index_digest") or data.get(
                    "build_index_digest"
                )
                if isinstance(digest, str) and digest:
                    labels["build_index_digest"] = digest
    if "source_image" not in labels:
        labels["source_image"] = "unknown"
    return labels


def _print_dry_run(
    *,
    pulp_url: str,
    pulp_python_repository: str,
    pulp_domain: str | None,
    artifacts: tuple[PythonArtifact, ...],
    upload_workers: int,
    pulp_labels: dict[str, str],
    content_collision_policy: str = "error",
    allow_missing_attestations: bool = False,
) -> None:
    """Echo what a dry-run would do."""
    click.echo(f"Distribution: {pulp_python_repository}")
    click.echo(f"Pulp URL: {pulp_url}")
    if pulp_domain:
        click.echo(f"Pulp domain: {pulp_domain}")
    click.echo(f"Artifacts: {len(artifacts)}")
    click.echo(f"Upload workers: {upload_workers}")
    for a in artifacts:
        marker = "attested" if a.attestations else "no attestation"
        click.echo(f"  {a.relative_path} ({marker})")
    click.echo(
        "Files without an attestation: "
        + (
            "published anyway (--allow-missing-attestations)"
            if allow_missing_attestations
            else "publish fails"
        )
    )
    click.echo(
        "Existing filenames: skipped when sha256 matches; on sha256 "
        "mismatch: "
        + {
            "error": "publish fails",
            "replace": "stale unit is replaced",
            "skip": "file is skipped (counted and reported)",
            "skip-transitive": "extraPurls closure files are skipped, "
            "anything else fails",
        }.get(content_collision_policy, content_collision_policy)
        + " (--content-collision-policy)"
    )
    click.echo(
        f"\ndry-run: would upload {len(artifacts)} artifact(s) to {pulp_url}"
    )
    if artifacts:
        click.echo(f"Would associate to repository: {pulp_python_repository}")
        for a in artifacts:
            click.echo(
                f"  hosted-pulp --dry-run python content upload"
                f" --file {a.file_path} --sha256 {a.sha256}"
                f" --pulp-labels '{json.dumps(pulp_labels)}'"
                + (" --attestations <json>" if a.attestations else "")
            )
        hrefs = ", ".join(
            f"/pulp/api/v3/content/python/packages/{a.relative_path}/"
            for a in artifacts[:2]
        )
        if hrefs:
            click.echo(
                "  hosted-pulp --dry-run python repository modify"
                f" --name {pulp_python_repository}"
                " --add-content-units <hrefs> --wait"
            )


@dataclass(frozen=True)
class _PublishPlan:
    """Outcome of checking local artifacts against the repository."""

    to_upload: tuple[PythonArtifact, ...]
    identical: tuple[PythonArtifact, ...]
    skipped_conflict: tuple[PythonArtifact, ...]
    stale_hrefs: tuple[str, ...]
    replaced: tuple[str, ...]


def _coordinate_pairs(purls: tuple[str, ...]) -> set[tuple[str, Version]]:
    """Return (canonical name, Version) pairs for mappable coordinates."""
    pairs: set[tuple[str, Version]] = set()
    for purl in purls:
        coord = parse_pypi_purl(purl)
        if not coord:
            continue
        _, canonical_name, version = coord
        try:
            pairs.add((canonical_name, Version(version)))
        except InvalidVersion:
            continue
    return pairs


def _plan_against_repository(
    client: PulpPythonClient,
    repo: PythonRepositoryState,
    artifacts: list[PythonArtifact],
    *,
    content_collision_policy: str,
    primary_purls: tuple[str, ...] = (),
    extra_purls: tuple[str, ...] = (),
) -> _PublishPlan:
    """Decide per filename whether to skip, upload, or replace.

    Runs before any upload so a conflict never leaves a partial publish.

    ``content_collision_policy`` is one of the ``PYTHON_COLLISION_POLICIES``
    values. ``primary_purls`` and ``extra_purls`` carry the build-index
    primary/produced and ride-along lists; both are consulted only for
    ``skip-transitive``. A filename matching both is treated as primary
    (fails closed): purls win over extraPurls.

    Raises:
        click.ClickException: Two local files share a filename with
            different content, or a filename exists in the repository with
            different content under ``error`` (or ``skip-transitive`` for
            any file not uniquely attributable to extraPurls).

    """
    seen: dict[str, str] = {}
    for artifact in artifacts:
        previous = seen.setdefault(artifact.filename, artifact.sha256)
        if previous != artifact.sha256:
            raise click.ClickException(
                f"{artifact.filename} appears more than once in the files "
                "directory with different content; refusing to publish"
            )

    to_upload: list[PythonArtifact] = []
    identical: list[PythonArtifact] = []
    skipped_conflict: list[PythonArtifact] = []
    stale: list[str] = []
    replaced: list[str] = []
    conflicts: list[str] = []
    done: set[str] = set()
    primary_supported = any(purl_is_supported(purl) for purl in primary_purls)
    shared: set[tuple[str, Version]] = set()
    if content_collision_policy == COLLISION_POLICY_SKIP_TRANSITIVE:
        for role, purls in (
            ("purls", primary_purls),
            ("extraPurls", extra_purls),
        ):
            for purl in purls:
                if not purl_is_supported(purl):
                    click.echo(
                        f"Warning: build-index {role} entry {purl!r} produced "
                        "no usable filename match; files it may produce "
                        "will fail closed"
                    )
        primary_pairs = _coordinate_pairs(primary_purls)
        shared = primary_pairs & _coordinate_pairs(extra_purls)
        if shared:
            click.echo(
                "Warning: build-index purls and extraPurls name the same "
                "project coordinates ("
                + ", ".join(f"{n}=={v}" for n, v in sorted(shared))
                + "); no conflicted file for them may skip, "
                "policy will fail closed"
            )
        if not primary_pairs:
            click.echo(
                "Warning: content collision policy 'skip-transitive' found "
                "no usable filename match for the build-index purls; "
                "every conflicted file will fail closed"
            )
    for artifact in artifacts:
        if artifact.filename in done:
            continue
        done.add(artifact.filename)
        existing = client.find_by_filename(
            artifact.filename, repo.latest_version_href
        )
        if not existing:
            to_upload.append(artifact)
            continue
        if any(row.sha256 == artifact.sha256 for row in existing):
            others = sum(1 for row in existing if row.sha256 != artifact.sha256)
            if others:
                click.echo(
                    f"Warning: {artifact.filename} is identical to some "
                    f"published unit(s), but {others} other unit(s) with "
                    "different bytes also exist under the same filename; "
                    "keeping published content, not uploading"
                )
            else:
                click.echo(
                    f"Skipping {artifact.filename} - identical content already "
                    f"in Pulp (sha256 {artifact.sha256})"
                )
            identical.append(artifact)
            continue
        if (
            len(existing) > 1
            and content_collision_policy != COLLISION_POLICY_REPLACE
        ):
            conflicts.append(
                f"{artifact.filename} (multiple content units in Pulp; "
                "refusing to guess)"
            )
            continue
        remote = ", ".join(row.sha256 for row in existing)
        click.echo(
            f"ERROR: {artifact.filename} already exists in Pulp with "
            f"DIFFERENT content\n  Local sha256:  {artifact.sha256}\n"
            f"  Remote sha256: {remote}"
        )
        if content_collision_policy == COLLISION_POLICY_REPLACE:
            # Collect every stale href (duplicates included): the replace
            # removes all of them in the same repository version that adds
            # the new unit.
            stale.extend(row.pulp_href for row in existing)
            replaced.append(artifact.filename)
            to_upload.append(artifact)
            continue
        skip = content_collision_policy == COLLISION_POLICY_SKIP or (
            content_collision_policy == COLLISION_POLICY_SKIP_TRANSITIVE
            and primary_supported
            and not shared
            and any(
                matches_distribution_filename(artifact.filename, purl)
                for purl in extra_purls
            )
            and not any(
                matches_distribution_filename(artifact.filename, purl)
                for purl in primary_purls
            )
        )
        if skip:
            click.echo(
                f"WARNING: {artifact.filename} already exists in Pulp with "
                "DIFFERENT content; keeping the published bytes and "
                "skipping this build's file "
                f"(content collision policy '{content_collision_policy}')"
            )
            skipped_conflict.append(artifact)
            continue
        conflicts.append(artifact.filename)

    if conflicts:
        raise click.ClickException(
            f"{len(conflicts)} blocked file(s) under content collision "
            f"policy '{content_collision_policy}': {', '.join(conflicts)}. "
            "Nothing was uploaded."
        )
    return _PublishPlan(
        tuple(to_upload),
        tuple(identical),
        tuple(skipped_conflict),
        tuple(stale),
        tuple(replaced),
    )


def _require_attestations(
    artifacts: tuple[PythonArtifact, ...], *, allow_missing: bool
) -> None:
    """Fail if a file about to be uploaded has no PEP 740 attestation.

    Raises:
        click.ClickException: A wheel or sdist has no ``.attestation``
            sidecar and ``allow_missing`` is not set.

    """
    missing = [a.relative_path for a in artifacts if a.attestations is None]
    if not missing:
        return
    message = (
        f"{len(missing)} file(s) have no {ATTESTATION_SUFFIX} sidecar: "
        f"{', '.join(missing)}"
    )
    if not allow_missing:
        raise click.ClickException(
            f"{message}. Run rh-sign-python-wheels first, or set "
            "--allow-missing-attestations (landing repositories only). "
            "Nothing was uploaded."
        )
    click.echo(f"Warning: {message}; publishing without attestations")


def _verify_published(
    client: PulpPythonClient,
    pulp_python_repository: str,
    artifacts: tuple[PythonArtifact, ...],
) -> None:
    """Fail unless the repository now holds exactly the local bytes."""
    repo = client.get_repository(pulp_python_repository)
    bad: list[str] = []
    for artifact in artifacts:
        rows = client.find_by_filename(
            artifact.filename, repo.latest_version_href
        )
        if len(rows) != 1 or rows[0].sha256 != artifact.sha256:
            bad.append(artifact.filename)
    if bad:
        raise click.ClickException(
            "After publishing, Pulp does not hold the local content for: "
            f"{', '.join(bad)}"
        )


def _load_publish_roles(
    files_dir: Path,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Read the extract-filter build-index roles for ``skip-transitive``.

    Returns the ``purls`` and ``extraPurls`` lists written by
    extract-filter next to the payload directory. Fails closed because a
    ride-along wheel misclassified as a primary would be silently
    skipped under a policy written for frozen closure content.

    Raises:
        click.ClickException: The file is missing, unreadable, or malformed.

    """
    roles_path = files_dir / PUBLISH_ROLES_FILENAME
    if not roles_path.is_file():
        raise click.ClickException(
            f"content collision policy 'skip-transitive' requires "
            f"{PUBLISH_ROLES_FILENAME} next to the payload (written by "
            "extract-filter); it is missing. Nothing was uploaded."
        )
    try:
        roles = json.loads(roles_path.read_text(encoding="utf-8"))
        extra = roles["extraPurls"]
        purls = roles["purls"]

    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise click.ClickException(
            f"{PUBLISH_ROLES_FILENAME} is malformed: {exc}. Nothing was uploaded."
        ) from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise click.ClickException(
            f"{PUBLISH_ROLES_FILENAME} could not be read: {exc}. "
            "Nothing was uploaded."
        ) from exc
    if not isinstance(extra, list) or not isinstance(purls, list):
        raise click.ClickException(
            f"{PUBLISH_ROLES_FILENAME} is malformed: 'extraPurls' and "
            "'purls' must be lists. Nothing was uploaded."
        )
    if not all(isinstance(p, str) for p in (*purls, *extra)):
        raise click.ClickException(
            f"{PUBLISH_ROLES_FILENAME} is malformed: purl entries must "
            "be strings. Nothing was uploaded."
        )
    return tuple(purls), tuple(extra)


def _upload_to_pulp_via_cli(
    ctx: GlobalContext,
    config: PulpConfig,
    build: PythonBuildOutput,
    pulp_url: str,
    pulp_python_repository: str,
    pulp_labels: dict[str, str],
    upload_workers: int,
    allow_empty: bool = False,
    content_collision_policy: str = "error",
    allow_missing_attestations: bool = False,
) -> tuple[PublishResult, int, int]:
    """Upload orphans and associate via ``hosted-pulp`` CLI.

    Existing repository content is checked first: identical filenames are
    skipped, different bytes fail under ``error`` (default), are replaced
    under ``replace``, and are skipped under ``skip`` (any file) or
    ``skip-transitive`` (extraPurls closure files only). The result is
    verified afterwards for the files that were uploaded. Files about to be
    uploaded must carry an attestation unless ``allow_missing_attestations``.
    """
    uploaded = 0
    skipped = 0

    # Filter out missing files early (warn+skip, like java)
    uploadable: list[PythonArtifact] = []
    for artifact in build.artifacts:
        if not artifact.file_path.exists():
            click.echo(f"Warning: skipping missing: {artifact.relative_path}")
            skipped += 1
        else:
            uploadable.append(artifact)

    if not uploadable:
        if not allow_empty:
            raise click.ClickException(
                f"No Python distributions found in {build.files_dir}; "
                f"refusing to publish empty set (use --allow-empty to allow)"
            )
        # Missing-file skips or --allow-empty → produce zero-upload result
        publish_result = PublishResult(
            pulp_url=pulp_url,
            distribution=pulp_python_repository,
            artifacts_uploaded=0,
            artifacts_skipped=skipped,
            artifacts_identical=0,
            artifacts_replaced=0,
            artifacts_collision_skipped=0,
            coordinates=(),
            published_at=datetime.now(timezone.utc).isoformat(),
            repository_version=None,
            content_unit_hrefs=(),
            pulp_labels=pulp_labels,
        )
        return publish_result, uploaded, skipped

    primary_purls: tuple[str, ...] = ()
    extra_purls: tuple[str, ...] = ()
    if content_collision_policy == COLLISION_POLICY_SKIP_TRANSITIVE:
        primary_purls, extra_purls = _load_publish_roles(build.files_dir)

    with PulpPythonClient(config, pulp_python_repository) as client:
        repo = client.get_repository(pulp_python_repository)
        plan = _plan_against_repository(
            client,
            repo,
            uploadable,
            content_collision_policy=content_collision_policy,
            primary_purls=primary_purls,
            extra_purls=extra_purls,
        )
        _require_attestations(
            plan.to_upload, allow_missing=allow_missing_attestations
        )
        return _publish_planned(
            ctx,
            config,
            client,
            repo,
            plan,
            pulp_url,
            pulp_python_repository,
            pulp_labels,
            upload_workers,
            skipped,
        )


def _publish_planned(
    ctx: GlobalContext,
    config: PulpConfig,
    client: PulpPythonClient,
    repo: PythonRepositoryState,
    plan: _PublishPlan,
    pulp_url: str,
    pulp_python_repository: str,
    pulp_labels: dict[str, str],
    upload_workers: int,
    skipped: int,
) -> tuple[PublishResult, int, int]:
    """Upload and associate the planned artifacts, then verify the result."""
    from slan_cuan.pulp.cli import modify_python_repository, upload_python_content

    uploaded = 0
    content_hrefs: list[str] = []
    skipped += len(plan.identical)
    skipped += len(plan.skipped_conflict)
    uploadable = list(plan.to_upload)

    if not uploadable:
        # Everything already published with identical content or skipped
        # under a conflict policy.
        return (
            PublishResult(
                pulp_url=pulp_url,
                distribution=pulp_python_repository,
                artifacts_uploaded=0,
                artifacts_skipped=skipped,
                artifacts_identical=len(plan.identical),
                artifacts_replaced=len(plan.replaced),
                artifacts_collision_skipped=len(plan.skipped_conflict),
                coordinates=(),
                published_at=datetime.now(timezone.utc).isoformat(),
                repository_version=None,
                content_unit_hrefs=(),
                pulp_labels=pulp_labels,
            ),
            0,
            skipped,
        )

    # Upload orphans — optionally parallel
    def _upload_one(artifact: PythonArtifact) -> str:
        if ctx.verbose:
            note = (
                "with attestation" if artifact.attestations else "no attestation"
            )
            click.echo(f"Uploading: {artifact.relative_path} ({note})")
        href = upload_python_content(
            artifact.file_path,
            config,
            sha256=artifact.sha256,
            pulp_labels=pulp_labels,
            attestations=artifact.attestations,
            verbose=ctx.verbose,
        )
        if ctx.verbose:
            click.echo(f"  -> {href}")
        return href

    upload_failed = 0
    with ThreadPoolExecutor(max_workers=upload_workers) as executor:
        futures = {executor.submit(_upload_one, a): a for a in uploadable}
        for fut in as_completed(futures):
            artifact = futures[fut]
            try:
                href = fut.result()
            except PulpError as e:
                if e.status_code != 503:
                    raise
                click.echo(
                    f"Warning: Pulp returned recoverable HTTP 503 for"
                    f" {artifact.relative_path}; continuing with the"
                    " publish loop."
                )
                skipped += 1
                upload_failed += 1
                continue
            content_hrefs.append(href)
            uploaded += 1

    if upload_failed > 0:
        raise click.ClickException(
            f"{upload_failed} upload(s) failed with 503; failing publish"
        )

    attested = sum(1 for a in uploadable if a.attestations)
    click.echo(
        f"Attestations sent with upload: {attested} of {len(uploadable)} file(s)"
    )
    if plan.skipped_conflict:
        click.echo(
            f"Skipped - collision, kept published "
            f"({len(plan.skipped_conflict)}): "
            + ", ".join(sorted(a.filename for a in plan.skipped_conflict))
        )

    repository_version = None
    if content_hrefs and plan.stale_hrefs:
        # One modify call adds the new units and removes the stale ones, so
        # the repository never has two units (or none) for a filename.
        click.echo(
            f"Replacing {len(plan.stale_hrefs)} stale content unit(s): "
            f"{', '.join(plan.replaced)}"
        )
        modified = client.modify_repository(
            repo.pulp_href,
            content_hrefs,
            remove_content_unit_hrefs=list(plan.stale_hrefs),
        )
        repository_version = modified.repository_version
    elif content_hrefs:
        click.echo(f"Adding {len(content_hrefs)} content unit(s) to repository")
        modify_result = modify_python_repository(
            pulp_python_repository,
            content_hrefs,
            config,
            verbose=ctx.verbose,
        )
        # modify returns task result; extract repository_version if present
        if isinstance(modify_result, dict):
            repository_version = modify_result.get(
                "repository_version"
            ) or modify_result.get("repositoryVersion")
            if repository_version is not None:
                repository_version = str(repository_version)
            if ctx.verbose and repository_version:
                click.echo(f"  -> repository version: {repository_version}")

    _verify_published(client, pulp_python_repository, plan.to_upload)

    publish_result = PublishResult(
        pulp_url=pulp_url,
        distribution=pulp_python_repository,
        artifacts_uploaded=uploaded,
        artifacts_skipped=skipped,
        artifacts_identical=len(plan.identical),
        artifacts_replaced=len(plan.replaced),
        artifacts_collision_skipped=len(plan.skipped_conflict),
        coordinates=(),
        published_at=datetime.now(timezone.utc).isoformat(),
        repository_version=repository_version,
        content_unit_hrefs=tuple(content_hrefs),
        pulp_labels=pulp_labels,
    )
    return publish_result, uploaded, skipped


@click.command("publish")
@click.option(
    "--pulp-url",
    required=True,
    type=str,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_URL",
    help="Pulp instance base URL (e.g. https://pulp.example.com).",
)
@click.option(
    "--pulp-python-repository",
    required=True,
    type=str,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_PYTHON_REPOSITORY",
    help="Pulp Python repository name for artifact upload.",
)
@click.option(
    "--pulp-domain",
    type=str,
    default="lightwell",
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_DOMAIN",
    help="Pulp domain for hosted content API (e.g. 'lightwell').",
)
@click.option(
    "--files-dir",
    required=True,
    type=click.Path(path_type=Path),
    envvar="SLAN_CUAN_PYTHON_PUBLISH_FILES_DIR",
    help="Directory with filtered Python distributions (extract-filter output).",
)
@click.option(
    "--snapshot-path",
    type=click.Path(path_type=Path),
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_SNAPSHOT_PATH",
    help="Path to snapshot spec JSON (for pulp_labels source_image).",
)
@click.option(
    "--insecure",
    is_flag=True,
    default=False,
    help="Disable TLS certificate verification.",
)
@click.option(
    "--pulp-auth-type",
    type=click.Choice(["tbr", "cert"], case_sensitive=False),
    default="tbr",
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_AUTH_TYPE",
    help="Pulp authentication method.",
)
@click.option(
    "--pulp-username",
    type=str,
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_USERNAME",
    help="Username for TBR basic auth.",
)
@click.option(
    "--pulp-password",
    type=str,
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_PASSWORD",
    help="Password for TBR basic auth.",
)
@click.option(
    "--pulp-client-cert",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_CLIENT_CERT",
    help="Client certificate path for entitlement cert auth.",
)
@click.option(
    "--pulp-client-key",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_CLIENT_KEY",
    help="Client key path for entitlement cert auth.",
)
@click.option(
    "--upload-workers",
    type=click.IntRange(min=1),
    default=DEFAULT_UPLOAD_WORKERS,
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_UPLOAD_WORKERS",
    help="Number of concurrent upload threads.",
)
@click.option(
    "--pulp-task-timeout",
    type=click.FloatRange(min=1.0),
    default=2700.0,
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_TASK_TIMEOUT",
    help="Maximum time in seconds to wait for Pulp tasks.",
)
@click.option(
    "--allow-empty",
    is_flag=True,
    default=False,
    help="Allow publishing with zero artifacts.",
)
@collision_policy_option(
    PYTHON_COLLISION_POLICIES,
    "SLAN_CUAN_PYTHON_PUBLISH_CONTENT_COLLISION_POLICY",
)
@click.option(
    "--allow-missing-attestations",
    is_flag=True,
    default=False,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_ALLOW_MISSING_ATTESTATIONS",
    help=(
        "Publish files that have no <file>.attestation sidecar (PEP 740) "
        "instead of failing. Use only for landing repositories. Default: "
        "fail, uploading nothing."
    ),
)
@click.pass_obj
def publish(
    ctx: GlobalContext,
    pulp_url: str,
    pulp_python_repository: str,
    pulp_domain: str | None,
    files_dir: Path,
    snapshot_path: Path | None,
    insecure: bool,
    pulp_auth_type: str,
    pulp_username: str | None,
    pulp_password: str | None,
    pulp_client_cert: Path | None,
    pulp_client_key: Path | None,
    upload_workers: int,
    pulp_task_timeout: float,
    allow_empty: bool,
    content_collision_policy: str,
    allow_missing_attestations: bool,
) -> None:
    """Publish Python distributions to Pulp via hosted-pulp CLI."""
    if ctx.verbose:
        click.echo(f"Pulp URL: {pulp_url}")
        click.echo(f"Distribution: {pulp_python_repository}")
        click.echo(f"Pulp domain: {pulp_domain or 'lightwell'}")
        click.echo(f"Auth type: {pulp_auth_type}")
        click.echo(f"Upload workers: {upload_workers}")
        click.echo(f"Files dir: {files_dir}")

    # Resolve files_dir
    if not files_dir.exists():
        raise click.ClickException(f"Directory does not exist: {files_dir}")
    if not files_dir.is_dir():
        raise click.ClickException(f"Not a directory: {files_dir}")

    if content_collision_policy == COLLISION_POLICY_SKIP_TRANSITIVE:
        # Dry-run must fail the same way the real run would: a missing
        # or malformed roles file is a release-blocking condition.
        _load_publish_roles(files_dir)

    # Discover artifacts
    build = PythonBuildOutput.from_files_dir(files_dir)
    if ctx.verbose:
        click.echo(f"Discovered {len(build.artifacts)} Python artifact(s)")
        for a in build.artifacts:
            size = a.file_path.stat().st_size
            click.echo(f"  {a.relative_path} ({size} bytes)")

    pulp_labels = _pulp_labels_from_snapshot(snapshot_path, files_dir)

    # Handle insecure / ca_cert for PulpConfig
    ca_cert = ctx.ca_cert if ctx.ca_cert and ctx.ca_cert.exists() else None
    verify_ssl = not insecure

    config = PulpConfig(
        base_url=pulp_url,
        verify_ssl=verify_ssl,
        ca_cert=ca_cert,
        domain=pulp_domain or "lightwell",
        auth_type=pulp_auth_type.lower(),
        username=pulp_username,
        password=pulp_password,
        client_cert=pulp_client_cert,
        client_key=pulp_client_key,
        task_timeout=pulp_task_timeout,
        verbose=ctx.verbose,
    )

    if ctx.dry_run:
        _print_dry_run(
            pulp_url=pulp_url,
            pulp_python_repository=pulp_python_repository,
            pulp_domain=pulp_domain,
            artifacts=build.artifacts,
            upload_workers=upload_workers,
            pulp_labels=pulp_labels,
            content_collision_policy=content_collision_policy,
            allow_missing_attestations=allow_missing_attestations,
        )
        return

    publish_result, uploaded, skipped = _upload_to_pulp_via_cli(
        ctx,
        config,
        build,
        pulp_url,
        pulp_python_repository,
        pulp_labels,
        upload_workers,
        allow_empty=allow_empty,
        content_collision_policy=content_collision_policy,
        allow_missing_attestations=allow_missing_attestations,
    )

    # Persist result
    result_path = files_dir / PUBLISH_RESULT_FILENAME
    publish_result.save(result_path)
    click.echo(f"Publish result: {result_path}")

    # Tekton result
    if ctx.tekton_results_dir:
        write_tekton_result(
            ctx.tekton_results_dir, "PULP_LABELS", json.dumps(pulp_labels)
        )
        write_tekton_result(
            ctx.tekton_results_dir,
            "PUBLISH_RESULT_PATH",
            str(result_path),
        )
        write_tekton_result(
            ctx.tekton_results_dir,
            "ARTIFACTS_COLLISION_SKIPPED",
            str(publish_result.artifacts_collision_skipped),
        )

    click.echo(f"Artifacts uploaded: {uploaded}")
    if skipped:
        click.echo(f"Artifacts skipped: {skipped}")
    if publish_result.repository_version:
        click.echo(f"Repository version: {publish_result.repository_version}")
