# Contributing

## Prerequisites

- Python >= 3.11
- [Poe the Poet](https://poethepoet.naber.io/) task runner (installed with dev extras)

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

## Before Every Change

Run the full check suite before pushing:

```bash
poe check
```

This runs, in order:

1. **Lint** (`poe lint`) — Ruff linter checks (pycodestyle, pyflakes, isort, tidy-imports, debugger calls)
2. **Format** (`poe format-check`) — Ruff formatting verification
3. **Unit tests** (`poe test-unit`) — Pytest suite

All three must pass.

## Individual Tasks

| Task | Command | Description |
|---|---|---|
| Lint | `poe lint` | Check for lint violations |
| Format check | `poe format-check` | Verify formatting without changes |
| Format fix | `poe fmt` | Apply formatting |
| Auto-fix lint | `poe format-fix` | Fix lint violations where possible |
| Unit tests | `poe test-unit` | Run unit tests |

## Code Style

- **Line length**: 82 characters
- **Imports**: absolute only (no relative imports)
- **Formatter/linter**: Ruff — do not use Black, isort, or flake8 separately
- **Test files**: named `*_test.py`, under `tests/` in a directory mirroring the package layout (e.g. `tests/java/sign_test.py` for `slan_cuan/java/sign.py`)
- **Docstrings**: every module, class, and public method must have a docstring (one-line when sufficient)

## CLI Development

See [docs/cli.md](docs/cli.md) for the CLI architecture,
global options, and environment variable conventions.

## Adding a New Subcommand

1. **Create the module** -- Add a module with a single `@click.command()` function. Ecosystem-agnostic commands go in `slan_cuan/tasks/`; ecosystem-specific commands go in their ecosystem package (`slan_cuan/java/`, `slan_cuan/python/`, `slan_cuan/javascript/`). Use `@click.pass_obj` to receive the `GlobalContext`. Include a docstring for `--help` output.

2. **Register the command** -- For a top-level command, import it and call `main.add_command(<name>)` in `slan_cuan/cli.py` (re-export it from `slan_cuan/tasks/__init__.py` if it lives in `tasks/` or `java/`). For an ecosystem group command, add it to that package's group in its `cli.py` (e.g. `python_cli.add_command(...)`). New ecosystems get their own package and group, registered in `slan_cuan/cli.py`.

3. **Add tests** -- Create a test module under `tests/<area>/` following the `*_test.py` naming convention. Test both missing-required and happy-path invocations using Click's `CliRunner`.

4. **Environment variables** -- Automatic. The command's flags are recognized as `SLAN_CUAN_<SUBCOMMAND>_<FLAG>` (including the group name for grouped commands, e.g. `SLAN_CUAN_PYTHON_PUBLISH_<FLAG>`) with no additional configuration.

5. **Add documentation** -- Create `docs/<name>.md` following the structure of the existing subcommand docs. Link it from the subcommands table in [docs/cli.md](docs/cli.md#subcommands).

6. **Tekton Task** -- Add the matching Task YAML under `tekton/tasks/` (or `tekton/tasks/<ecosystem>/`), named `slan-cuan-<subcommand>`, and add it to the table in [docs/tekton.md](docs/tekton.md#task-naming-convention). `tests/integrity/` verifies the Task's env vars match the command's options.

7. **Tekton bundle** -- CI automatically includes all YAML files from `tekton/tasks/` in the Tekton bundle. No manual bundle configuration needed.

8. **Verify** -- Run `poe check`. All three checks (lint, format, unit tests) must pass.
