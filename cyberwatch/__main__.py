"""Allow ``python -m cyberwatch``."""

import sys

from cyberwatch.cli import main

if __name__ == "__main__":
    sys.exit(main())
