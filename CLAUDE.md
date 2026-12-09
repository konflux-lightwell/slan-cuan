# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**slan-cuan** is the release pipeline for Red Hat Lightwell's artifacts across language ecosystems (Java/Maven, Python, JavaScript/npm). It is a Python CLI application packaged in a container image alongside Tekton Task definitions. The container image produced by this repository serves double duty: it provides both the Tekton Tasks (for Konflux pipeline orchestration) and the Python application that those Tasks execute.

Lightwell backports security fixes (CVEs) onto older versions of open-source libraries. Upstream builders (e.g. PNC for Java, Konflux component builds for Python/npm) produce the patched artifacts; `slan-cuan` releases them.

## Architecture

### Release Pipeline Stages

The shared stages are common to all ecosystems; each ecosystem plugs in its own extract/publish logic:

1. **Extract** -- Pull artifacts from the build's container image (Java: PNC image; Python/JavaScript: component images listed in the Konflux snapshot)
2. **Identify** -- Determine components, coordinates (Maven GAV / PyPI / npm purl), and metadata
3. **Sign / attest** -- Java: sign artifacts on RADAS. JavaScript: cosign-signed npm attestations. Python: Tekton Chains provenance fetched, release payload filtered against build-index purls
4. **Register** -- Upload SBOMs and attestations to Atlas/Trustify (TPA) for vulnerability cross-referencing
5. **Publish** -- Push artifacts to Pulp (Maven, Python, npm, or file repositories) for distribution via `packages.redhat.com`

JavaScript additionally maintains npm "Trusted Libraries" compliance records (levels and dependency gaps) in OCI via the `javascript closure` commands.

### Repository Layout

Shared core and per-ecosystem packages live side by side; ecosystem-specific code must not leak into the shared core.

- `slan_cuan/` -- shared core: `cli.py` (entrypoint), `models.py`, `oci.py`, `snapshot.py`, `provenance.py` (Chains), `http.py`, `utils/`
- `slan_cuan/tasks/` -- ecosystem-agnostic commands (`register`, `generate-security-metadata[-from-snapshot]`, build-index helper)
- `slan_cuan/java/` -- Java: `extract`, `sign`, `publish`, `inject-sboms`, Maven/OSV helpers
- `slan_cuan/python/` -- Python: `extract-filter`, `publish`, PyPI filename/purl kernel
- `slan_cuan/javascript/` -- JavaScript/npm: `extract`, `upload`, `closure` (compliance graph), attestation, SBOM, provenance, semver
- `slan_cuan/pulp/` -- Pulp REST clients (Maven/file/npm/python) plus a wrapper around the `hosted-pulp` CLI binary (installed in the image, used by Python publish)
- `slan_cuan/trustify/` -- Trustify (TPA) client
- `tekton/tasks/` -- Task manifests (Java and ecosystem-agnostic at top level; `python/`, `javascript/` per ecosystem)
- `tekton/tasks/npm/` + `scripts/npm/` -- older shell-script-based npm tasks, not backed by CLI subcommands
- `tests/` -- unit tests (`*_test.py`) mirroring the package layout (`tests/java/`, `tests/python/`, `tests/javascript/`, `tests/pulp/`, ...); `tests/integrity/` holds CLI<->Tekton contract tests, driven off the real Task YAMLs and a vendored `release-service-catalog` pipeline fixture (`vendor/release-service-utils` is a git submodule)

### CLI Structure

Top-level group `slan-cuan` (`slan_cuan/cli.py`) with global options `--verbose`, `--dry-run`, `--ca-cert`, `--tekton-results-dir`. Ecosystem-agnostic and Java commands are top-level (`extract`, `sign`, `inject-sboms`, `publish`, `register`, `generate-security-metadata`, `generate-security-metadata-from-snapshot`); Python and JavaScript commands are grouped (`slan-cuan python ...`, `slan-cuan javascript ...`, `slan-cuan javascript closure ...`). New ecosystems get their own package and command group.

Each subcommand that runs in a pipeline maps 1:1 to a Tekton Task; a few `javascript closure` commands (`seed`, `rebalance`, `show`, `show-index`) are ops-only with no Task.

For details on the subcommand pattern and environment variable conventions, see [CLI documentation](docs/cli.md).

### Configuration

12-factor style (12factor.net): every setting is configurable via environment variables. CLI flags override environment variables when both are set. No config files.

### Container Image Layout

The single container image (based on the Konflux `task-runner` image) contains:
- The Python CLI application (entrypoint)
- Tekton Task YAML definitions (embedded at `/tekton/tasks/`)
- Supporting binaries: `cosign` (npm attestation signing), `hosted-pulp` (pinned by job id + sha256 in the Dockerfile), `kubectl`, `oras`/Tekton tooling from the base image

Task definitions are also published as a Tekton OCI bundle (`<tag>-bundle`) for the `bundles` resolver. See [Tekton Bundle](docs/tekton.md#tekton-bundle).

### Tekton Tasks

Each pipeline-facing CLI subcommand has a corresponding Task under `tekton/tasks/`, named `slan-cuan-<subcommand>` (ecosystem-specific manifests under `tekton/tasks/<ecosystem>/`). See [Tekton integration](docs/tekton.md) for the full list and environment variable mapping, and `tekton/tasks/` for the authoritative set.

| Subcommand | Tekton Task |
|------------|-------------|
| `extract` | `slan-cuan-extract` |
| `inject-sboms` | `slan-cuan-inject-sboms` |
| `sign` | `slan-cuan-sign` |
| `register` | `slan-cuan-register` |
| `publish` | `slan-cuan-publish` |
| `generate-security-metadata` | `slan-cuan-generate-security-metadata` |
| `generate-security-metadata-from-snapshot` | `slan-cuan-generate-security-metadata-from-snapshot` |
| `python extract-filter` | `slan-cuan-extract-filter` |
| `python publish` | `slan-cuan-python-publish` |
| `javascript extract` | `slan-cuan-javascript-extract` |
| `javascript upload` | `slan-cuan-javascript-upload` |
| `javascript closure update` | `slan-cuan-javascript-closure-update` |

**Invariant:** When adding or modifying a CLI subcommand, the corresponding
Tekton Task MUST be updated (and vice versa). The Task's `run` step
environment variables must match the subcommand's Click options and their
`envvar=` declarations. `tests/integrity/` enforces this; run it after any CLI or Task change.

## Domain Context

### Upstream Systems

- **PNC (Project Newcastle)** -- IBM's enterprise Java build system. Produces the Java artifacts that `slan-cuan` releases. Generates CycloneDX SBOMs and SLSA provenance via its PiG component.
- **balor-cuan** -- Experimental hermetic archival within Lightwell. Uses a Python Click CLI (`cuan`) with `onboard` and `refire` subcommands.
- **Konflux snapshots / component images** -- Source of Python and JavaScript artifacts and Tekton Chains provenance.
- **Hermeto** (formerly Cachi2) -- Red Hat's dependency pre-fetch tool for hermetic builds.

### Downstream Systems

- **Trustify (TPA)** -- SBOM ingestion and continuous CVE cross-referencing service.
- **Pulp** -- Repository management for artifact distribution (S3 + CDN); Maven, Python, npm, and file repositories are used.
- **Enterprise Contract (Conforma)** -- Policy-as-code gate evaluated before release.

### Konflux Integration

Tasks run inside Konflux pipelines. Key patterns:
- **Trusted Artifacts (TA)** -- Source and build outputs pass between Tasks as OCI artifacts (`SOURCE_ARTIFACT`), not PVC-backed workspaces.
- **Tekton Chains** -- SLSA provenance signing happens automatically for container images; JAR-level attestation requires explicit `ARTIFACT_OUTPUTS` type hints.
- **Bundle-referenced Tasks** -- Tasks are published as a Tekton OCI bundle at `quay.io/light-castle/slan-cuan:<tag>-bundle`. Consumers reference individual Tasks via the `bundles` resolver. See [Tekton Bundle](docs/tekton.md#tekton-bundle).
- **computeResources** -- Override step-level resource limits at the PipelineRun level via `taskRunSpecs[]` to avoid quota exhaustion from Tekton's container-per-step model.

## Documentation

This project uses **progressive disclosure** with three layers:

1. **`README.md`** -- Map-of-content index. Links to everything, explains nothing in depth.
2. **`docs/`** -- Detailed documentation on architecture, domain concepts, Tekton integration, and operations.
3. **`CONTRIBUTING.md`** -- Development workflow, coding standards, and conventions. Serves both human contributors and agentic tools.

**Never duplicate information across layers.** Link to the specific header in the canonical location instead. When adding or modifying documentation, find where the topic already lives before writing. If a concept is explained in `docs/`, CONTRIBUTING.md and README.md should link to it, not restate it.

**This file (`CLAUDE.md`) follows the same rule.** Once `CONTRIBUTING.md` and `docs/` exist, move detailed content there and replace it here with links to the specific headers (e.g., `[CLI Structure](CONTRIBUTING.md#cli-structure)`, `[Konflux Integration](docs/tekton.md#konflux-integration)`). The `CLAUDE.md` should contain only what Claude Code needs beyond what those files already provide.

## Code Formatting

**Before every commit**, run `ruff check --fix . && ruff format .` (or the
equivalent `poe fmt && poe format-fix`) to fix lint and formatting issues.
Always verify with `ruff check . && ruff format --check .` afterwards. Never
commit code that fails these checks.

If a virtual environment exists at `.venv/`, use `.venv/bin/ruff`; otherwise
fall back to `uvx ruff`.

## Naming Convention

The Lightwell project uses an Irish mythology naming convention:
- **balor-fianna** -- production CI pipeline (GitLab CI + Tekton/Konflux)
- **balor-cuan** -- hermetic archival and offline rebuild
- **slan-cuan** -- release pipeline (this project)
