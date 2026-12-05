# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `audit-dependencies`: finds known-vulnerable versions a project allows. It
  checks every version each dependency line in `pyproject.toml` allows, and
  whether any package that depends on a transitive dependency allows a
  vulnerable version of it. `--fix` refreshes `uv.lock`, raises the floors past
  the vulnerable versions, and adds a floor for each such transitive dependency
  to the dependency list that installs it, removing that floor once nothing
  needs it.

[Unreleased]: https://github.com/DrollRobot/audit-dependencies/commits/HEAD
