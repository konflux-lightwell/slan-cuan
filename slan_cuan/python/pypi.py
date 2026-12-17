"""PyPI filename and PURL conventions for the Python ecosystem.

This is the ecosystem-specific kernel behind the (ecosystem-generic)
build-index filter engine in ``slan_cuan.tasks.build_index``: it maps
PURL coordinates to the distribution filenames they can produce and
recognizes distribution-shaped filenames. When a second ecosystem needs
filtering, the equivalent kernel for that ecosystem lives beside this
module and the engine dispatches on the build-index ``ecosystem`` field.
"""

from __future__ import annotations

import re

from packageurl import PackageURL
from packaging.utils import parse_wheel_filename
from packaging.version import InvalidVersion, Version

_SIDECAR_SUFFIXES = (".sha256", ".sha512", ".sha1", ".md5", ".asc", ".sig")

# Versions accepted for filename candidate generation. Anything outside
# this charset (fnmatch metacharacters, slashes, whitespace) would let a
# malformed build-index entry widen the candidate match, so unmappable
# coordinates simply yield no patterns and every consumer fails closed.
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,63}")

# PyPI project-name grammar (PEP 508): alnum start/end with alnum/._-
# inside. fnmatch metacharacters anywhere in a decoded name would widen
# the candidate match onto unrelated projects.
_NAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,213}[A-Za-z0-9])?")

_WHEEL_SUFFIX = ".whl"

# Every filename shaped like a Python distribution artifact. This is the
# single source of truth: ``is_distribution_filename`` filters on it and
# ``matches_distribution_filename`` strips these suffixes when parsing, so
# the two can never drift apart.
_DIST_FILENAME_SUFFIXES = (
    _WHEEL_SUFFIX,
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tar.xz",
    ".zip",
)

# Source-archive suffixes (everything except wheels) drive sdist filename
# candidates.
_SDIST_FILENAME_SUFFIXES = tuple(
    suffix for suffix in _DIST_FILENAME_SUFFIXES if suffix != _WHEEL_SUFFIX
)


def canonicalize_name(name: str) -> str:
    """Canonicalize a package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_pypi_purl(purl: str) -> tuple[str, str, str] | None:
    """Parse a PyPI PURL string into (purl_name, canonical_name, version).

    The PURL name is normalized per the purl spec (lowercase, underscores
    to hyphens) but preserves dots, which PEP 503 canonicalization would
    collapse -- dotted project names such as ``zope.interface`` keep the
    dot in their sdist filenames.

    Accepts 'pkg:pypi/name@version' (with optional namespace or qualifiers).
    Returns None if the PURL is not a valid PyPI PURL or missing name/version.
    """
    try:
        p = PackageURL.from_string(purl)
        if p.type == "pypi" and p.name and p.version:
            return p.name, canonicalize_name(p.name), p.version
    except ValueError:
        pass
    return None


def get_base_artifact_filename(filename: str) -> str:
    """Strip known sidecar checksum/signature extensions.

    Strips chained sidecar extensions, so e.g. ``pkg-1.0.whl.asc.sha256``
    (a checksum of a detached signature) reduces to ``pkg-1.0.whl``.
    """
    base = filename
    changed = True
    while changed:
        changed = False
        for suffix in _SIDECAR_SUFFIXES:
            if base.endswith(suffix):
                base = base[: -len(suffix)]
                changed = True
                break
    return base


def is_distribution_filename(filename: str) -> bool:
    """Whether a file looks like a Python distribution artifact or sidecar.

    This is the filter's removal predicate: only distribution-shaped files
    are ever removed. Anything else in the payload -- most importantly the
    ``chains-provenance/`` directory that extract-py-artifacts writes and
    rh-sign-python-wheels consumes to build PEP 740 attestations -- passes
    through untouched. Non-distribution files are never upload targets for
    twine, so passing them through cannot leak out-of-scope content.
    """
    base = get_base_artifact_filename(filename).lower()
    return base.endswith(_DIST_FILENAME_SUFFIXES)


def purl_is_supported(purl_str: str) -> bool:
    """Return True if the purl carries validated PyPI coordinates."""
    coord = parse_pypi_purl(purl_str)
    if not coord:
        return False
    purl_name, _canonical_name, version = coord
    if not _VERSION_RE.fullmatch(version):
        return False
    if not _NAME_RE.fullmatch(purl_name):
        return False
    try:
        Version(version)
    except InvalidVersion:
        return False
    return True


def _matches_wheel(filename: str, canonical_name: str, version: str) -> bool:
    """Return True if *filename* is a wheel built for name@version."""
    try:
        dist, ver, _build, _tags = parse_wheel_filename(filename)
    except ValueError:
        return False
    return canonicalize_name(dist) == canonical_name and Version(
        str(ver)
    ) == Version(version)


def _matches_sdist(filename: str, canonical_name: str, version: str) -> bool:
    """Return True if *filename* is an sdist built for name@version.

    Strips a known source-archive suffix, then splits ``name-version`` at
    every dash and compares coordinates with PEP 440 equality, so spelling
    variants of the same version match (``1.0rev1`` == ``1.0.post1``) in
    both directions.
    """
    suffix = next(
        (
            candidate
            for candidate in _SDIST_FILENAME_SUFFIXES
            if filename.endswith(candidate)
        ),
        None,
    )
    if suffix is None:
        return False
    core = filename[: -len(suffix)]
    want = Version(version)
    # Split the filename at every dash and collect the distinct coordinate
    # interpretations it could represent. A filename like widget-1-2.tar.gz
    # is ambiguous (widget @ 1.post2 or widget-1 @ 2); matching anything
    # would let one scoped release retain another project's artifact, so
    # ambiguity is rejected outright.
    interpretations: set[tuple[str, Version]] = set()
    for match in re.finditer(r"-", core):
        name_part, version_part = core[: match.start()], core[match.start() + 1 :]
        try:
            parsed = Version(version_part)
        except InvalidVersion:
            continue
        interpretations.add((canonicalize_name(name_part), parsed))
    if len(interpretations) != 1:
        return False
    (name, version_obj) = next(iter(interpretations))
    return name == canonical_name and version_obj == want


def matches_distribution_filename(filename: str, purl_str: str) -> bool:
    """Return True if *filename* is a distribution built for the purl coordinate.

    Works for wheels and for every source-archive suffix in
    ``_SDIST_FILENAME_SUFFIXES``; invalid coordinates and non-distribution
    filenames never match.
    """
    coord = parse_pypi_purl(purl_str)
    if not coord:
        return False
    _purl_name, canonical_name, version = coord
    if not purl_is_supported(purl_str):
        return False
    base = get_base_artifact_filename(filename).lower()
    if base.endswith(_WHEEL_SUFFIX):
        return _matches_wheel(base, canonical_name, version)
    return _matches_sdist(base, canonical_name, version)
