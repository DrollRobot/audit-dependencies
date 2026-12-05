# Agent releasing instructions

- If the user asked you to read this file, treat that as them asking you to
  perform the prodedure described below. When replying to the user, do not describe
  every step taken, only decisions and further action required.

## Commit
- Review before writing commit messages: [AGENTS.COMMITTING.md](AGENTS.COMMITTING.md).
- Commit all untracked files.

## Refresh and audit dependencies

1. **Audit dependency floors for known-vulnerable versions:**
   ```
   uv audit --resolution lowest-direct
   ```
   For any advisory reported, raise that dependency's floor in
   `[project.dependencies]` (or its dependency group) to the fixed version.
   If `uv lock` then fails, see step 4.

2. **Refresh the lockfile** within existing pyproject.toml bounds. The
   pre-commit hooks run from the venv, so this updates them too:
   ```
   uv lock --upgrade
   ```

3. **Surface upgrades still blocked by version bounds:**
   ```
   uv tree --outdated --depth 1 --all-groups   # direct deps only
   ```
   Any package still annotated with a newer `(latest: ...)` version is held back
   by an upper bound in pyproject.toml (usually a new major release).

   `uv tree` does not check two kinds of dependency. Check them by hand:
   - **Git dependencies:** the `tag` in `[tool.uv.sources]` sets the version. For
      each one, list the repo's tags, newest first, and compare the first to the
      pinned tag:
      ```
      git ls-remote --tags --refs --sort=-v:refname <repo url>
      ```
   - **Build backend:** `uv tree` does not list `[build-system] requires`. Print
      the newest `uv-build`, and compare it to the `uv_build` bound there:
      ```
      echo uv-build | uv pip compile - --no-header --no-annotate --quiet
      ```

   Report each upgrade this step finds to the user for a decision. Do not raise
   version bounds or change pinned tags without consulting the user.

4. **Audit for known vulnerabilities:**
   ```
   uv audit
   ```
   If a vulnerability is reported, fix it at the resolver-input layer:
   - Direct dependency: raise its version floor in `[project.dependencies]`
      (or its dependency group) to the patched version.
   - Transitive dependency: add a floor to `[tool.uv] constraint-dependencies`,
      with the advisory ID in a comment:
      ```toml
      [tool.uv]
      constraint-dependencies = [
         "somepkg>=1.2.3",  # GHSA-xxxx/CVE-2026-xxxx; prune when upstream requires it
      ]
      ```
   - Then re-lock and re-run until clean:
      ```
      uv lock
      uv audit
      ```
   If the new floor makes `uv lock` fail, the error names one of two causes:
   - Another dependency still pins the vulnerable range. Upgrade that
      dependency if possible; otherwise stop and consult the user before
      considering `[tool.uv] override-dependencies`, which forces past the
      conflicting pin at the cost of ignoring it.
   - The fixed version needs a newer Python than `requires-python` allows.
      Never keep the vulnerable version to keep Python support. Stop and
      consult the user, then raise `requires-python` only as far as the fix
      needs, with the advisory ID in a comment.

5. **Install the final lockfile and test:**
   ```
   uv sync --all-groups --all-extras     # install the refreshed lockfile
   ```
   Re-run the test suite as described in [AGENTS.TESTING.md](AGENTS.TESTING.md)
   before continuing.

## Review/Update Documentation

- If there have been any user-facing changes to the package, review the README.md
   and all .md files in the root of docs/. Consult the user if anything should be
   added/removed/updated.
- Don't review or modify files in docs/reference. (built by mkdocs)
- Build the docs and fix any warnings:
   ```
   uv run mkdocs build --strict          # build docs, fail on warnings
   ```

## Update CHANGELOG.md

`CHANGELOG.md` in the repo root is the authoritative changelog.
Before proceeding, fetch and review <https://keepachangelog.com> to get the
current format rules. Do not rely on training data -- request a fresh copy every time.

**Deviation from Keep a Changelog:** version headings end with a title after the
date. Use this format in place of Keep a Changelog's `## [1.2.3] - 2026-01-31`:
```markdown
## [1.2.3] - 2026-01-31 - <title>
```
- `<title>` is a few words naming the release's main changes.

`CHANGELOG.md` is for the people who use the package. The test for an entry: include a change
only if a user would notice or care about it. That means a new feature, a change in behavior
(with any step the user must take), a fix for a bug in a released version, or a security fix.
Leave out refactors, tests, CI, formatting, internal docs, and dependency updates that fix no
security issue.

**How to finish the changelog before tagging a new release**

1. **Review `[Unreleased]`** against the test above. Cut entries that fail it, merge entries
   that cover the same change, and shorten entries that hold low-level detail.

2. **Check for missed changes.** List the commits since the last release:
   ```powershell
   $prevTag = git describe --tags --abbrev=0   # most recent tag
   git log "$prevTag..HEAD" --oneline          # no tag yet: git log --oneline
   ```
   Add only changes that pass the test and are not already covered. If the audit steps above
   fixed a vulnerability, add a Security entry.

3. **Pick the version.** Propose one based on the entries, following Semantic Versioning, and
   confirm it with the user.

4. **Turn `[Unreleased]` into the release section:**
   - Rename its heading to `## [<version>] - <today> - <title>`.
   - If no entries remain, the section holds one line: "No user-facing changes."
   - Add a new, empty `## [Unreleased]` heading above it.
   - Update the link references at the bottom of the file: point `[Unreleased]` at
     `compare/v<version>...HEAD`, and add a `[<version>]` link comparing the previous tag to
     `v<version>` (first release: link the `v<version>` tag).
   - Do not edit any earlier release's section.

## Commit any remaining files.

## Prompt user to finish the process.
- The user sets the package version to the confirmed version, merges into `main`, creates
   the tag, and pushes.
