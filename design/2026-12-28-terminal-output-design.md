# Terminal output design

## Intent

The report lists every vulnerability it finds. For one project, 209 of 283 output lines were
individual vulnerabilities. The user rarely needs them, and the items that need a decision are
hard to find. Agents run the command correctly today, but the same text fills their context.

Goals:

- The default report shows what `--fix` will change, or changed, and what needs a decision.
- Vulnerability details are printed only with `--verbose`.
- JSON output has the same two levels, so an agent reads only what it acts on.
- A progress bar replaces the line printed for each lookup.
- The visual style is in one module that other scripts can reuse.

Not goals:

- Changing what the audit checks, what `--fix` changes, or the exit codes.
- Publishing the style module as its own package. That is a separate, later project.

## Approaches

1. **Use `rich` (picked by the user).** It draws panels, color and progress bars, and handles
   terminal width and older Windows consoles. It is the easiest way to reproduce one style
   across scripts. It adds `rich`, `markdown-it-py`, `mdurl` and `pygments` to the runtime
   dependencies.
2. **Write the color and progress bar code in this package.** It adds no dependencies, but this
   package would have to handle terminal width and older Windows consoles, and other scripts
   would be harder to keep consistent with it.

The user also picked the panel style from three samples: rounded boxes, violet accent, gold
border on decisions.

## Command line

| Option | Result |
|---|---|
| (none) | Short report for people |
| `--verbose`, `-v` | Adds the details listed below |
| `--format json` | Short JSON |
| `--format json --verbose` | Full JSON, with every key the command prints today |

## Report for people

```
my-tool  18 direct lines, 62 transitive packages checked
+- --fix will change 17 -------------------------------------------------+
| raise  requests  >=2.32.4,<3 -> >=2.33.0,<3    project.dependencies    |
| add    aiohttp   >=3.14.4                      project.dependencies    |
+------------------------------------------------------------------------+
Not checked: my-library (not from PyPI)
+- Needs your decision: 1 -----------------------------------------------+
| cryptography 49.0.0                                                    |
| No dependency list installs it without a condition. Add a floor line   |
| with a matching marker by hand.                                        |
+------------------------------------------------------------------------+
* FINDINGS  run with --fix to apply 17 changes, 1 decision left
```

The sketch uses ASCII. A terminal shows rounded box characters.

- **Changes panel.** One row for each package: `raise`, `add` or `remove`. A package whose floor
  goes in several lists has one row that names them all. With `--fix`, the title is
  "Changed: N". Updates to the `[tool.audit-dependencies.transitive]` record are shown only with
  `--verbose`.
- **Not checked.** One line that names each skipped package and the reason.
- **Decisions panel.** Findings that `--fix` cannot resolve, and upper bounds that hold back a
  newer release. It is the last panel, so it is next to the prompt. When it holds a finding, it
  ends with "Run with --verbose for vulnerability details."
- **Status line.** `CLEAN`, `FINDINGS` or `ERROR`, then the next step. After `--fix` changes
  files, the next step is to review the changes, install the updated `uv.lock` and run the tests.
  Upper bounds alone do not change `CLEAN` or exit code 0. The line then says how many there are.
- **Errors.** A red panel holds the error and its next step. The report also lists any changes
  that were made before the error and kept. Findings from an unfinished audit are shown only with
  `--verbose`, because they are incomplete.
- A panel with nothing in it is not printed.

`--verbose` adds: vulnerability IDs, aliases, summaries and fixed versions; the vulnerable
versions each line allows; why each transitive package needs a floor; floors that are still
needed; record updates; uv commands that ran; and PyPI versions that cannot be parsed.

## JSON

Short JSON keeps today's key names. It holds the project, result, exit code, error, next steps,
`files_changed`, changes, findings, upper bounds that hold back newer releases, unchecked
packages, and floors that were or can be removed. It leaves out:

- `advisories`, and the advisory and vulnerable version lists in each finding
- the `reason` of each transitive finding
- floors that are still needed
- `commands` and `unparsable_versions`

It has no indentation, to use fewer tokens. In both levels, `next_steps` refers to JSON fields
instead of report headings.

This changes what `--format json` prints for existing users. The changelog says so, and names
`--verbose` as the way to get the old output.

## Progress

The audit reports stages instead of text messages: a label, a total when it is known, and each
completed item. The bar restarts for each stage, because later totals depend on earlier results.
A stage with no known total, such as running `uv lock`, shows a moving bar. Lookups inside a
stage do not start another bar.

The bar is written to stderr and erased when the audit ends, fails or is cancelled. It appears
only in text format when stderr is a terminal. Otherwise no progress is printed.

## Output that is not a terminal

When stdout is a pipe or a file, the text report has the same content with plain ASCII headings,
no boxes, no color and no wrapping. `NO_COLOR` turns off color in a terminal.

## Style module

`src/audit_dependencies/style.py` holds all use of `rich`.

- It imports only the standard library and `rich`. A test enforces this, so the file can be
  copied or moved to a shared package without changes.
- Its functions are named for their purpose, not for auditing: a headline, a panel, a table of
  rows, a status line and a progress bar.
- Callers choose a role (`accent`, `attention`, `good`, `bad`, `dim`), never a color. One theme
  object maps roles to colors, so another script can change the palette in one place.
- It decides between the terminal and plain forms, so callers do not check.
- It never reads `rich` markup from the text it is given. Text such as `my-library[cache]`
  would otherwise lose its brackets.

`report.py` decides what to show and calls the style module. The existing removal of control
characters from outside text stays.

## Tests

- Style module: terminal and plain forms, roles, bracketed text, narrow widths, allowed imports.
- Report: each panel in both levels, `--fix` and report-only modes, clean, error, and piped
  output that is ASCII only.
- JSON: the short form leaves out the listed keys, and the verbose form has every key in today's output.
- Progress: stages and totals, and no progress output for JSON or when stderr is not a terminal.

## Other changes

- Add `rich>=15,<16`, then run the audit on this project and add any floors it asks for.
- Update `docs/usage.md`, `docs/getting-started.md` and the changelog.
- `AGENTS.RELEASING.md` tells agents to run the text report and refers to its headings. Draft a
  change with `review-drafts` that uses `--format json`. The copies in the
  other repos need the same change after a release.

## Left to the builder

Function signatures, exact label wording, stage names, and how the runner passes stages to the
progress bar.
