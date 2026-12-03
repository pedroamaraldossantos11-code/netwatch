#!/usr/bin/env python3
"""Ponto de entrada do NetWatch: ``python netwatch.py [opções]``."""

import sys

if sys.version_info < (3, 9):
    sys.exit("NetWatch requer Python 3.9 ou mais recente.")

from netwatch.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
