"""Golden check: Tekton Task params keep their historical defaults.

A previous bulk edit turned every ``default: ""`` into ``default: "error"``,
which made default invocations of the npm/JS/python publishers crash on
typed CLI options. This test locks the intended non-empty defaults per
task so unrelated params cannot silently change again.
"""

from __future__ import annotations

from pathlib import Path

import yaml

TASK_YAML_DIR = Path(__file__).resolve().parents[2] / "tekton" / "tasks"


def _params(filename: str) -> dict[str, object]:
    doc = yaml.safe_load((TASK_YAML_DIR / filename).read_text())
    return {p["name"]: p.get("default") for p in doc["spec"]["params"]}


_EXPECTED_NON_EMPTY: dict[str, dict[str, object]] = {
    "python/slan-cuan-python-publish.yaml": {
        "PAYLOAD_DIR": "/var/workdir/files",
        "PULP_AUTH_SECRET": "rhtl-pulp-credentials-secret",
        "PULP_DOMAIN": "lightwell",
        "PULP_TASK_TIMEOUT": "2700",
        "UPLOAD_WORKERS": "4",
        "ALLOW_MISSING_ATTESTATIONS": "false",
        "caTrustConfigMapKey": "ca-bundle.crt",
        "caTrustConfigMapName": "trusted-ca",
        "catalogGitRevision": "main",
        "catalogGitUrl": "https://github.com/konflux-lightwell/release-service-catalog.git",
        "dataDir": "/var/workdir",
        "CONTENT_COLLISION_POLICY": "error",
    },
    "javascript/slan-cuan-javascript-upload.yaml": {
        "COSIGN_SECRET_NAME": "konflux-cosign-signing-production",
        "INSECURE": "false",
        "PULP_AUTH_TYPE": "tbr",
        "PULP_CERT_SECRET": "pulp-client-cert-unset",
        "PULP_TASK_TIMEOUT": "2700",
        "REQUIRE_ATTESTATIONS": "false",
        "SERVICE_ACCOUNT_SECRET_NAME": "rhtl-pulp-credentials-secret",
        "caTrustConfigMapKey": "ca-bundle.crt",
        "caTrustConfigMapName": "trusted-ca",
        "catalogGitRevision": "main",
        "catalogGitUrl": "https://github.com/konflux-lightwell/release-service-catalog.git",
        "dataDir": "/var/workdir/content",
        "filesDir": "files",
        "ociArtifactExpiresAfter": "1d",
        "CONTENT_COLLISION_POLICY": "error",
    },
    "npm/upload-npm-pulp.yaml": {
        "COSIGN_SECRET_NAME": "konflux-cosign-signing-production",
        "PULP_API_ROOT": "/api/",
        "REQUIRE_ATTESTATIONS": "false",
        "SERVICE_ACCOUNT_SECRET_NAME": "rhtl-pulp-credentials-secret",
        "caTrustConfigMapKey": "ca-bundle.crt",
        "caTrustConfigMapName": "trusted-ca",
        "catalogGitRevision": "main",
        "catalogGitUrl": "https://github.com/konflux-lightwell/release-service-catalog.git",
        "dataDir": "/var/workdir/content",
        "filesDir": "files",
        "ociArtifactExpiresAfter": "1d",
        "CONTENT_COLLISION_POLICY": "error",
    },
}


def test_expected_non_empty_defaults() -> None:
    """Every parameter's non-empty default matches the reviewed table."""
    for filename, expected in _EXPECTED_NON_EMPTY.items():
        params = _params(filename)
        non_empty = {
            name: default
            for name, default in params.items()
            if default not in ("", None)
        }
        assert non_empty == expected, f"{filename}: {non_empty}"


def test_typed_numeric_params_have_numeric_or_empty_defaults() -> None:
    """Numeric-typed CLI knobs must never receive a non-numeric default."""
    numeric_params = {
        "python/slan-cuan-python-publish.yaml": [
            "UPLOAD_WORKERS",
            "PULP_TASK_TIMEOUT",
        ],
        "javascript/slan-cuan-javascript-upload.yaml": [
            "PULP_TASK_TIMEOUT",
            "PULP_MAX_TOTAL_TASK_TIMEOUT",
        ],
        "npm/upload-npm-pulp.yaml": [],
    }
    for filename, names in numeric_params.items():
        params = _params(filename)
        for name in names:
            value = params[name]
            assert value in ("", None) or str(value).isdigit(), (
                f"{filename}: {name} default {value!r} is not numeric/empty"
            )
