"""Permite executar o projeto com ``python -m netwatch``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
