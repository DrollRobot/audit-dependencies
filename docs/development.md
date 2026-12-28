# Development

## Set up a development environment

```bash
git clone git@github.com:DrollRobot/audit-dependencies.git
cd audit-dependencies
uv sync --all-groups --all-extras
uv run pre-commit install
uv run pre-commit install --hook-type pre-push
```

## Run the tests

[AGENTS.TESTING.md](https://github.com/DrollRobot/audit-dependencies/blob/main/AGENTS.TESTING.md)
lists the checks and tests to run, and the commands for each.

## Contribute

[CONTRIBUTING.md](https://github.com/DrollRobot/audit-dependencies/blob/main/CONTRIBUTING.md)
covers the code layout, the docs build and pull requests.

## Security updates

Dependabot security fixes are merged automatically once CI passes.
A fix that reaches users is released automatically as a new patch version.
