# slan-cuan

Release tooling for Red Hat Lightwell artifacts, shared across language ecosystems. For Java it extracts artifacts from PNC container images, signs them, registers SBOMs and attestations, and publishes to Pulp for distribution via `packages.redhat.com`. For Python it extracts wheels from component images, fetches Tekton Chains provenance, and filters release payloads against build-index purls. For JavaScript it extracts npm packages from component images, uploads them to a Pulp npm repository with SBOMs and cosign attestations, and maintains npm compliance ("Trusted Libraries") records in OCI. Further ecosystems are expected to land as additional packages.

Packaged as a single container image that provides the Python CLI application (one entrypoint, ecosystem-specific subcommands) and Tekton Task definitions for Konflux pipeline orchestration.

## Repository layout

Shared core and per-ecosystem packages live side by side; an ecosystem kernel never leaks into the shared core.

```
slan_cuan/              # shared core: OCI client, models, utils, snapshot parsing,
                        #   Chains provenance fetching, CLI entrypoint
slan_cuan/tasks/        # ecosystem-agnostic commands (register,
                        #   generate-security-metadata[-from-snapshot])
slan_cuan/java/         # Java ecosystem: extract, sign, publish, inject-sboms, maven helpers
slan_cuan/python/       # Python ecosystem: PyPI filename/PURL kernel, extract-filter, publish
slan_cuan/javascript/   # JavaScript ecosystem: extract, upload, closure (compliance graph)
slan_cuan/pulp/         # Pulp REST clients and hosted-pulp CLI wrapper
slan_cuan/trustify/     # Trustify (TPA) client
tekton/tasks/           # Tekton Task manifests, one per pipeline-facing CLI subcommand
                        #   (Java and ecosystem-agnostic at the top level)
tekton/tasks/python/    # Python-ecosystem task manifests
tekton/tasks/javascript/# JavaScript-ecosystem task manifests
tekton/tasks/npm/       # older shell-script-based npm tasks (scripts/npm/)
tests/                  # unit tests (*_test.py) mirroring the package layout;
                        #   tests/integrity/ holds CLI<->Tekton contract tests
vendor/                 # git submodule: release-service-utils
```

## Documentation

| Document | Purpose |
|----------|---------|
| [CLI Reference](docs/cli.md) | Global options, environment variables, architecture, all subcommands |
| [Extract](docs/extract.md) | Extract artifacts from PNC container images |
| [Sign](docs/sign.md) | Cryptographically sign Maven artifacts via Konflux direct signing |
| [Register](docs/register.md) | Upload SBOMs to Trustify for vulnerability cross-referencing |
| [Publish](docs/publish.md) | Publish Maven artifacts to Pulp |
| [Tekton Tasks](docs/tekton.md) | Tekton Task definitions, per-ecosystem pipeline topology, and integration |
| [Integrity Tests](tests/integrity/README.md) | CLI<->Tekton pipeline contract tests, vendored `release-service-catalog` fixture |
| [Contributing](CONTRIBUTING.md) | Development setup, code style, adding subcommands |
