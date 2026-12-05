"""Run the command as ``python -m audit_dependencies``."""

from __future__ import annotations

import sys

from audit_dependencies.cli import main

if __name__ == "__main__":
    sys.exit(main())
