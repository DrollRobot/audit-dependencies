# audit-dependencies

[![CI](https://github.com/DrollRobot/audit-dependencies/actions/workflows/ci.yml/badge.svg)](https://github.com/DrollRobot/audit-dependencies/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.14-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

`audit-dependencies` checks a uv project's dependencies for versions with known
vulnerabilities. It checks every version each dependency line in `pyproject.toml` allows, not
only the version in `uv.lock`. With `--fix`, it raises version floors past the vulnerable
versions. It is for people who maintain Python projects with uv.

Documentation: https://DrollRobot.github.io/audit-dependencies/

## License

MIT; see [LICENSE](LICENSE).
