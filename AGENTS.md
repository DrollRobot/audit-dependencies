# Agent Rules

## Package Purpose
`audit-dependencies` is a command, installed with `uv tool install`. It checks a uv project's
dependencies for versions with known vulnerabilities, using PyPI and OSV. With `--fix`, it
raises version floors in the project's pyproject.toml and refreshes uv.lock.
- docs/usage.md documents what the command checks and changes. `--help` gives usage only.
  Update docs/usage.md in the same change as the behavior it describes.
- Runtime imports: the standard library, `packaging` and `tomlkit`. `packaging` gives pip's
  version rules; never compare versions with hand-written code. `tomlkit` edits
  pyproject.toml without losing its comments.
- Only the names of packages that uv.lock records as coming from PyPI are sent to PyPI or OSV.
  Names of packages from git, URLs, local paths or other indexes never leave the machine.
- The tests for src/audit_dependencies/ that are not marked `live` send no network requests and
  do not run uv. They use the fakes in tests/_fakes.py for PyPI, OSV and uv.

## General rules
- Secrets never go in source, and never in plain text on disk.

## Code Formatting and Style
- Follow pep8 style guidelines.
- Always include thorough docstrings for all functions and classes.
- Line length limit: 100 characters.
- Use type hints for all function signatures.

## pre-commit
- Do not fight automatic formatting. Always commit autoformatting changes, even if
  they're out of scope for the current task.
- Formatting changes and detect-secrets updates to the .secrets.baseline are routine
  and expected. If all that's required is re-staging and re-committing, DO NOT REPORT
  TO THE USER. Only report when user interaction is required.

## detect-secrets
This repo uses detect-secrets.
- Do not try to work around secret detection by renaming, splitting
  strings, `# pragma: allowlist secret`, or any other means. Let detect-secrets do
  its job. A new entry in the baseline for a user to audit is not a problem to be
  avoided. Simply tell the user an audit is required.
- Baseline updates during pre-commit checks are expected. Do not attempt to revert.
- Agents can/should freely scan for secrets:
```bash
uv run detect-secrets scan --baseline .secrets.baseline
```
- Agents should NEVER regenerate the baseline from scratch.
```bash
detect-secrets scan > .secrets.baseline
```
- Agents should NEVER attempt to audit (users only), or modify the `.secrets.baseline`
  file directly.

## Commit Messages
Review before writing commit messages: [AGENTS.COMMITTING.md](AGENTS.COMMITTING.md).

## Testing
For instructions on writing and running tests: [AGENTS.TESTING.md](AGENTS.TESTING.md).
ALWAYS READ BEFORE WRITING NEW CODE.

## Build and Release
For build and release procedures, see [AGENTS.RELEASING.md](AGENTS.RELEASING.md).
