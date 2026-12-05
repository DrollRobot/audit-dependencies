# Usage

`audit-dependencies` checks a uv project's dependencies for versions with known
vulnerabilities. It reads version lists and dependency rules from PyPI, and advisories from
[OSV](https://osv.dev).

## Command line

```
audit-dependencies [PATH] [--path DIR] [--fix] [--format {text,json}]
```

| Option | What it does |
|---|---|
| `PATH` | A folder inside the project. The default is the current folder. The project is the nearest folder at or above it that holds `pyproject.toml`. |
| `--path DIR` | Same as `PATH`. Give one or neither, not both. |
| `--fix` | Refresh `uv.lock`, and add, raise or remove floors in `pyproject.toml`. Without it, no file changes. |
| `--format json` | Print the report as one JSON object. The default is `text`. |

## What it checks

- **Direct dependencies**, the lines in `pyproject.toml`: every version each
  line allows, not only the lowest. This finds a vulnerable version in the
  middle of a range.
- **Transitive dependencies**, the packages your dependencies pull in:
  whether any package that depends on one allows a vulnerable version of it,
  and whether the version in `uv.lock` is vulnerable. Either way, it needs a
  security floor (see below).
- **Only packages from PyPI.** Packages that `uv.lock` records as coming from
  git, a URL, a local path or another index are listed under "Not checked".
  Their names are never sent to PyPI or OSV, so private package names stay
  private.

## Report-only mode and `--fix`

Without `--fix`, the command changes no files. `uv.lock` must be up to date
with `pyproject.toml`.

With `--fix`, the command changes `pyproject.toml` and `uv.lock`:

1. It runs `uv lock --upgrade`.
2. It removes the security floors that are no longer needed (see below),
   then runs `uv lock`.
3. It raises the floor of each direct dependency line above that line's
   vulnerable versions, then runs `uv lock`.
4. It adds a security floor for each transitive package that needs one, then
   runs `uv lock`.
5. It checks the locked transitive versions again.
6. It brings each entry in the security floor record up to date (see below).

A raised line keeps its comment as it was. When a `uv lock` fails, the command
puts `pyproject.toml` and `uv.lock` back as they were before that step.

These are reported, never changed:

- upper bounds that hold back newer releases
- exact pins (`==`) on a vulnerable version
- vulnerabilities that have no fixed release
- transitive packages that need a floor but are installed only under a condition
  (a platform, Python version or extra marker)

## Security floors

A security floor is a dependency line the command adds for a transitive
package that could be installed at a vulnerable version, so that no install
gets the vulnerable versions. The lock file alone does not do that: people
who install the package with `pip install` or `uv tool install` never use its
`uv.lock`.

```toml
[project]
dependencies = [
    "requests>=2.33.0,<3",
    "urllib3>=2.6.0",  # added by audit-dependencies
]

[tool.audit-dependencies.transitive]
urllib3 = { safe-floor = "2.6.0", used-by = ["requests"] }
```

- **Where the line goes:** in the dependency list that installs the package.
  That is `[project] dependencies` when any runtime dependency needs it.
  Otherwise, each extra that needs it. Otherwise, each dependency group that
  needs it. Groups are not published, so a floor in a group protects only the
  project's own environments. A list that includes another list getting the
  line gets no line of its own. For example, `dev = [{include-group =
  "test"}]` gets no line when `test` gets one.
- **The record:** `[tool.audit-dependencies.transitive]` lists each floored
  package. Every dependency line for a listed package is a security floor
  line. `safe-floor` is the version the line starts at. `used-by` names the
  project's own dependencies that pull the package in, by any path. Both, and
  the comment on the line, are for people: the command brings them up to date
  on each `--fix` run, but never decides anything from them. The dependency
  line is what installs use. When the table is new, it is added at the end of
  `pyproject.toml`.
- **When a package needs a floor:** when any package that depends on it allows
  one of its vulnerable versions. For a package that depends on it and is a
  direct dependency, every version its line allows is checked. For a
  transitive one, its locked version is checked. When a rule cannot be read
  (the package that depends on it is not from PyPI, or PyPI has no dependency
  data for that release), the package needs a floor. A vulnerable version in
  `uv.lock` also adds a floor.
- **When a floor is removed:** when the same test finds it is no longer
  needed: nothing other than the project depends on the package, or every
  package that depends on it already excludes its vulnerable versions. Adding
  and removing use the same test, so a floor added on one run is not removed
  on the next.
- **To keep a package as a real dependency** (the project starts importing
  it), delete its entry from the record. The line then becomes an ordinary
  direct dependency, and the command never removes it.
- The command does not change `[tool.uv] constraint-dependencies`. Those
  entries apply only to the project's own environments, not to installs of
  the package.

## The report

The report lists what was checked, what was found and what was changed. It
ends with a "Next steps" list, which says what to do about each kind of
finding and about any error, then a `RESULT:` line. `--format json` prints
the same content as one JSON object.

## Exit status

| Status | Meaning |
|---|---|
| `0` | No allowed version is vulnerable. With `--fix`, this is the state after the fixes. |
| `1` | Findings remain. |
| `2` | The audit did not finish, or the command line was wrong. |
| `130` | Cancelled with Ctrl+C. |

## Run it only in projects you trust

Both modes run `uv lock`, and `uv lock` can run build code from the
project's dependencies.
