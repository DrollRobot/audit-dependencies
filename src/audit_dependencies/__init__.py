"""The audit-dependencies command: find known-vulnerable dependency versions a project allows.

The modules, in the order the command uses them:

    project    Finds the project. Reads dependency lines from pyproject.toml and packages
               from uv.lock.
    uv         Runs ``uv lock``, ``uv lock --check`` and ``uv lock --upgrade``.
    transport  Sends HTTPS requests to pypi.org and api.osv.dev and returns parsed JSON.
    pypi       Lists every released version of a package, and which ones are yanked.
    osv        Lists the advisories for each version of a package, and reads their details.
    checks     Finds the allowed versions, the vulnerable ones, and the new floor.
    edit       Rewrites dependency lines in pyproject.toml.
    runner     Runs the steps in order. Keeps a copy of each file before changing it.
    report     Prints the report and picks the exit code.
    cli        Parses the command line.
    errors     The errors that stop the audit.

The package compares versions with ``packaging``, the library pip uses for version rules. A
hand-written copy of those rules could get a comparison wrong and report a vulnerable version
as safe. It edits pyproject.toml with ``tomlkit``, which keeps the file's comments and layout.
"""
