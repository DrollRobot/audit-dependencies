# Getting started

## Install

```bash
uv tool install git+https://github.com/DrollRobot/audit-dependencies.git
```

## Before the first run

- uv must be on PATH. The command runs `uv lock`.
- The project must have `pyproject.toml` and `uv.lock` in the same folder.
- `uv.lock` must be up to date with `pyproject.toml`. If it is not, run `uv lock` first.

Run the command only in projects you trust. It runs `uv lock`, and `uv lock` can run build code
from the project's dependencies.

## Run a first audit

From any folder inside the project:

```bash
audit-dependencies
```

The command changes no files. It prints a report that ends with a "Next steps" list and a
`RESULT:` line. To make the changes the report suggests, run it again with `--fix`. See
[Usage](usage.md) for what `--fix` changes.
