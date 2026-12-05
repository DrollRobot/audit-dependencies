# Contributing to audit-dependencies
Thank you for your interest in contributing!

## Setting up a development environment
Requires Python 3.14 and [uv](https://docs.astral.sh/uv/).
```
git clone https://github.com/DrollRobot/audit-dependencies.git
cd audit-dependencies
uv sync --all-groups --all-extras
uv run pre-commit install
uv run pre-commit install --hook-type pre-push
```

## Running checks
The full list of lint, format, type-check, test, and pre-commit commands lives
in [AGENTS.TESTING.md](AGENTS.TESTING.md). Run those before opening a PR.

Pre-commit also runs lint, format, type check, and secret detection
automatically on every commit.

### Code structure
- `src/audit_dependencies/` -- the command's source (src layout). The docstring in
  `__init__.py` lists each module and what it does.
- `tests/` -- pytest test suite. `tests/_fakes.py` replaces PyPI, OSV and uv in the offline
  tests.
- `docs/` -- MkDocs documentation source. `docs/usage.md` documents what the command checks and
  changes.

### Naming and module conventions
- Network requests go through the `Transport` protocol in `transport.py`, and uv commands
  through the `UvRunner` protocol in `uv.py`. `runner.run_audit` takes a transport and a function
  that returns a uv runner as arguments, so tests pass fakes instead.
- An error that stops the audit is a subclass of `AuditError` in `errors.py`. Each one carries
  a next step, which the report prints under "Next steps". The command then exits with
  status 2.

### Public API
The package is a command, not a library, so `__init__.py` exports nothing. The command line
is its interface.

### Docs
```shell
# build HTML
uv run mkdocs build --strict

# live preview at http://127.0.0.1:8000
uv run mkdocs serve
```

### Type annotations
All functions must be fully annotated. The package ships a `py.typed` marker,
so downstream consumers depend on its type information.

## Pull requests
1. Branch from `develop` and open a PR against `develop`.
2. Run the checks and tests in [AGENTS.TESTING.md](AGENTS.TESTING.md) and ensure
   they pass clean.
3. Update `CHANGELOG.md` under `## [Unreleased]`.
4. Update docstrings and `docs/` if the command's behavior changed.

## Reporting issues
Use the GitHub issue templates for bugs and feature requests.
