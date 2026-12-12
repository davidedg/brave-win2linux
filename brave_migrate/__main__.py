"""Package entry point: ``python3 -m brave_migrate``.

Dispatches to the CLI, which applies the rule: explicit environment variables/flags
-> CLI; otherwise, in a graphical session (WAYLAND_DISPLAY/DISPLAY), -> guided GUI.
"""

import sys

from .ui.cli import main

if __name__ == "__main__":
    sys.exit(main())
