# Contributing to audit-dependencies
Thank you for your interest in contributing!

## Setting up a development environment
Requires Python 3.14 and [uv](https://docs.astral.sh/uv/).

```
git clone https://github.com/DrollRobot/audit-dependencies.git
cd audit-dependencies
```

```
uv sync --all-groups --all-extras
uv run pre-commit install
uv run pre-commit install --hook-type pre-push
```

## Running checks
The full list of lint, format, type-check, test, and pre-commit commands lives
in [AGENTS.TESTING.md](AGENTS.TESTING.md). Run those before opening a PR.

Pre-commit also runs lint, format, type check, and secret detection
automatically on every commit. Before each push, a person must audit every
possible secret in the commits being pushed:
`uv run detect-secrets audit .secrets.baseline`.

### Code structure
- `src/audit_dependencies/` -- the command's source (src layout). The docstring in
  `__init__.py` lists each module and what it does.
- `tests/` -- pytest test suite. `tests/_fakes.py` replaces PyPI, OSV and uv in the offline
  tests.
- `docs/` -- documentation source, built with Zensical. `docs/usage.md` documents what the command checks and
  changes.

### Naming and module conventions
- Network requests go through the `Transport` protocol in `transport.py`, and uv commands
  through the `UvRunner` protocol in `uv.py`. `runner.run_audit` takes a transport and a function
  that returns a uv runner as arguments, so tests pass fakes instead.
- An error that stops the audit is a subclass of `AuditError` in `errors.py`. Each one carries
  a next step, which the report prints with the error. The command then exits with
  status 2.

### Public API
The package is a command, not a library, so `__init__.py` exports nothing. The command line
is its interface.

### Docs
```shell
# build HTML
uv run zensical build --strict

# live preview at http://localhost:8000
uv run zensical serve
```

### Type annotations
All functions must be fully annotated. The package ships a `py.typed` marker,
so downstream consumers depend on its type information.

## Commits
These rules apply to everyone who commits to this repo, people and agents alike.

### Branch
Never commit on `main`. Work on `develop` or a branch made from it.

### Format
Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
and [qoomon's commit message guide](https://gist.github.com/qoomon/5dfcdf8eec66a051ecd85625518cfd13):
```
<type>(<scope>): <subject>

<body>

<footer>
```
- Types: `feat`, `fix`, `refactor`, `perf`, `style`, `test`, `docs`, `build`, `ops`, `chore`.
- Subject: imperative mood ("add", not "added" or "adds"), lower case first letter, no
  period at the end, about 50 characters or less.
- Body: optional. Wrap it at 72 characters.
- A breaking change has `!` before the colon, and a `BREAKING CHANGE:` footer when the
  subject does not explain it.

### One logical change per commit
- Commit each time one logical step works. Many small commits are better than one large
  one.
- Every commit passes the tests on its own.
- Never mix reformatting or renames with a change in behavior. Commit them separately.
- Split a change only when each part could stand alone and would be worth reverting on
  its own. Commit types label a commit. They are never a reason to split one.

Optional further reading:
[Pro Git: Commit Guidelines](https://git-scm.com/book/en/v2/Distributed-Git-Contributing-to-a-Project#_commit_guidelines).

### What the message says
- Write the message from the staged diff (`git diff --staged`), not from memory. The
  message describes how the commit's code differs from its parent commit.
- Leave out the history of the work. Approaches tried and dropped, bugs added and fixed
  before the commit, review rounds, and "tests pass" are not part of the change.
- The subject says what changes for the user or caller, not which function changed.
  - Bad: `fix(sync): update the features regex`
  - Good: `fix(sync): keep comments above a feature when updating`
- The body says why the change was made. Then it says what the diff does not show:
  limits, side effects, follow-up work. It does not list the files changed. Git records
  those.
- If the subject says it all, leave out the body.

## Pushing
After a push, every GitHub Actions job on the pushed commit must pass. If one fails, fix it,
even if it was failing before the push. The work is not done until all jobs pass.

## Pull requests
1. Branch from `develop` and open a PR against `develop`.
2. Run the checks and tests in [AGENTS.TESTING.md](AGENTS.TESTING.md) and ensure
   they pass clean.
3. Update `CHANGELOG.md` under `## [Unreleased]`.
4. Update docstrings and `docs/` if the command's behavior changed.

## Reporting issues
Use the GitHub issue templates for bugs and feature requests.
