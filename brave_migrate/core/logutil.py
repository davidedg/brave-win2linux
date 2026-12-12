"""Progress messages in the style of common.sh (but in Python).

These are plain ``print`` calls on stdout: no KDE/Qt dependency, so they stay usable
from the core. A future GUI can redirect them by replacing these functions.
"""

import os
import sys

_C = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _say(code, label, msg):
    print(("\033[%sm[%s]\033[0m " % (code, label) if _C else "[%s] " % label) + msg)


def info(m):
    _say("1;34", "INFO", m)


def ok(m):
    _say("1;32", " OK ", m)


def warn(m):
    _say("1;33", "WARN", m)
