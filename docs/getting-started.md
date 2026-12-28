# Getting started

## Install

```bash
uv tool install git+https://github.com/DrollRobot/audit-dependencies.git
```

## Before the first run

- uv must be on PATH. The command runs `uv lock`.
- The project must have `pyproject.toml` and `uv.lock` in the same folder.
- `uv.lock` must be up to date with `pyproject.toml`. If it is not, run `uv lock` first.

Run the command only in projects you trust. It runs `uv lock`, and `uv lock` can run build
code from the project's dependencies.

## Run a first audit

From any folder inside the project:

```bash
audit-dependencies
```

Run without arguments, the command doesn't change anything. It lists what `--fix` would
change, then what needs your decision, then the result. To make the changes, run it again
with `--fix`.


Full usage instructions:
[Usage](usage.md)
