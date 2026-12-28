# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `--verbose` shows vulnerability details and everything that needs no action.
- A progress bar replaces the line printed for each lookup.

### Changed

- The text report shows only changes, decisions and the result.
- `--format json` leaves out vulnerability details. Add `--verbose` to get every key.

### Fixed

- A package with a security floor in one dependency list now also gets one in other lists
  that install it.

## [0.1.0] - 2026-12-05 - Initial release

### Added

- `audit-dependencies` checks every version a uv project's dependency lines allow for known
  vulnerabilities, not only the locked version.
- `--fix` raises version floors past vulnerable versions, adds floors for transitive
  dependencies that need one, and refreshes `uv.lock`.
- `--format json` prints the report as JSON.

[Unreleased]: https://github.com/DrollRobot/audit-dependencies/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/DrollRobot/audit-dependencies/releases/tag/v0.1.0
