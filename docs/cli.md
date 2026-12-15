# CLI Reference

The `slan-cuan` command is the entry point for all pipeline stages across ecosystems (Java, Python, JavaScript). Each pipeline subcommand maps 1:1 to a pipeline stage and a Tekton Task.

## Architecture

Each subcommand lives in its own Python module, in `slan_cuan/tasks/` (ecosystem-agnostic) or an ecosystem package (see the [repository layout](../README.md#repository-layout)). Registration happens in `cli.py` via `main.add_command()`. Python and JavaScript commands are registered as command groups (`python_cli`, `javascript_cli`), which register their own subcommands; `javascript closure` is a nested group.

This keeps each stage independently testable and maintains a 1:1 correspondence between pipeline-facing Python commands and Tekton Tasks.

See [Adding a New Subcommand](../CONTRIBUTING.md#adding-a-new-subcommand) for the developer workflow.

## Global Options

These options apply to all subcommands and are defined on the top-level group. All subcommands receive them via the shared `GlobalContext` object.

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--verbose` | flag | `False` | Detailed progress and file listings |
| `--dry-run` | flag | `False` | Preview without side effects |
| `--ca-cert` | path | `None` | Custom CA certificate bundle for TLS |
| `--tekton-results-dir` | path | `None` | Directory for Tekton result files |

**Dry-run mode** executes all read operations normally but skips writes, displaying what would happen instead.

## Environment Variables

The CLI uses Click's `auto_envvar_prefix` with prefix `SLAN_CUAN`. Every flag maps to an environment variable automatically.

**Naming rules:**

- Global flags: `SLAN_CUAN_<FLAG>`
- Subcommand flags: `SLAN_CUAN_<SUBCOMMAND>_<FLAG>`
- Grouped subcommand flags include every group name: `SLAN_CUAN_PYTHON_PUBLISH_<FLAG>`, `SLAN_CUAN_JAVASCRIPT_CLOSURE_UPDATE_<FLAG>`

Hyphens in flag names become underscores. CLI flags always override environment variables when both are set.

| Flag | Environment Variable |
|------|---------------------|
| `--verbose` | `SLAN_CUAN_VERBOSE` |
| `--dry-run` | `SLAN_CUAN_DRY_RUN` |
| `--ca-cert` | `SLAN_CUAN_CA_CERT` |
| `--tekton-results-dir` | `SLAN_CUAN_TEKTON_RESULTS_DIR` |

**List-valued options:** Options that accept multiple values (e.g. `--ignore-patterns`) support comma-separated values in their environment variable form. For example, `SLAN_CUAN_SIGN_IGNORE_PATTERNS="pat1,pat2"` is equivalent to `--ignore-patterns pat1 --ignore-patterns pat2`.

Subcommand-specific variables are documented in each subcommand's reference page.

## OSIDB Proxy

Both `generate-security-metadata` and `generate-security-metadata-from-snapshot`
accept `--osidb-proxy`, with the shared environment variable
`SLAN_CUAN_OSIDB_PROXY`. The flag overrides the environment variable.

```bash
export SLAN_CUAN_OSIDB_PROXY=http://squid.corp.redhat.com:3128
slan-cuan generate-security-metadata-from-snapshot --snapshot-path snapshot.json --output-dir output
```

This setting routes only OSIDB token authentication and API requests through the
specified HTTP proxy. OSIDB API requests follow standard urllib proxy handling,
including `NO_PROXY` exclusions.
HTTPS uses CONNECT with certificate verification enabled. Kerberos initialization
and traffic to other services retain their existing behavior. An empty or unset
setting preserves the usual proxy environment handling.

For the Tekton Task parameter, see [OSIDB proxy configuration](tekton.md#osidb-proxy-configuration).

## Subcommands

### Top-level subcommands (Java and ecosystem-agnostic)

| Subcommand | Stage | Tekton Task | Description |
|------------|-------|-------------|-------------|
| [extract](extract.md) | Extract | `slan-cuan-extract` | Pull artifacts from PNC container images |
| `inject-sboms` | Prepare | `slan-cuan-inject-sboms` | Inject enriched CycloneDX SBOMs into the build output before signing |
| [sign](sign.md) | Sign | `slan-cuan-sign` | Cryptographically sign Maven artifacts via Konflux direct signing |
| [register](register.md) | Register | `slan-cuan-register` | Upload SBOMs to Trustify for vulnerability cross-referencing |
| [publish](publish.md) | Publish | `slan-cuan-publish` | Upload Maven artifacts to Pulp |
| `generate-security-metadata` | Prepare | `slan-cuan-generate-security-metadata` | Generate OSV/VEX security metadata for a PNC container image |
| `generate-security-metadata-from-snapshot` | Prepare | `slan-cuan-generate-security-metadata-from-snapshot` | Generate OSV security metadata for every component image in a snapshot |

Ecosystem-specific commands are grouped under their own namespace, e.g. `slan-cuan python <command>` or `slan-cuan javascript <command>`.

### `python` subcommands

| Subcommand | Tekton Task | Description |
|------------|-------------|-------------|
| `python extract-filter` | `slan-cuan-extract-filter` | Extract a release payload from the component image and filter it against build-index purls |
| `python publish` | `slan-cuan-python-publish` | Upload the Python release payload to Pulp via the `hosted-pulp` CLI (see [Tekton env mapping](tekton.md#python-publish)) |

### `javascript` subcommands

| Subcommand | Tekton Task | Description |
|------------|-------------|-------------|
| `javascript extract` | `slan-cuan-javascript-extract` | Extract npm packages from the snapshot's component images |
| `javascript upload` | `slan-cuan-javascript-upload` | Upload npm package tarballs to a Pulp npm repository |
| `javascript closure update` | `slan-cuan-javascript-closure-update` | Apply a release sidecar: update compliance doc, index, and waiters |
| `javascript closure seed` | No (ops-only) | Bootstrap compliance OCI documents for catalog packages missing one |
| `javascript closure rebalance` | No (ops-only) | Rebuild the closure index, and optionally re-derive gap lists |
| `javascript closure show` | No (ops-only) | Print a compliance document from OCI, or a local file verbatim |
| `javascript closure show-index` | No (ops-only) | Print the global closure index from OCI |
