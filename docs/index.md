# audit-dependencies

`audit-dependencies` checks a uv project's dependencies for versions with known
vulnerabilities. It checks every version each dependency line in `pyproject.toml` allows, not
only the version in `uv.lock`. With `--fix`, it raises version floors past the vulnerable
versions. It is for people who maintain Python projects with uv.

- [Getting started](getting-started.md): install the command and run a first audit.
- [Usage](usage.md): the command-line options, what the command checks, what `--fix` changes,
  security floors, the report and the exit status.
- [Development](development.md): set up a development environment, run the tests, and
  contribute.
- [Reference](reference/audit_dependencies.md): the code's API, generated from its docstrings.
