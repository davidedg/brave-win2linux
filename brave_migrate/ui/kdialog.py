"""Concrete frontend based on kdialog (native KDE, no Python dependency).

Each method runs 'kdialog' as a subprocess and interprets the exit code and
stdout. kdialog exits with 0 on confirm/choice and with a non-zero code on
cancel/close: that is the "cancelled" signal.

Known limits (acceptable for the first version, PySide6 improves on them later):
separate windows in sequence, no "back" button, no progress shown (it waits and
summarizes at the end).
"""

import os
import shutil
import subprocess

from .frontend import Frontend


class KdialogUnavailable(Exception):
    pass


class KdialogFrontend(Frontend):
    TITLE = "Brave profile migration"

    def __init__(self, title=None):
        if shutil.which("kdialog") is None:
            raise KdialogUnavailable("kdialog is not installed: sudo dnf install kdialog")
        if title:
            self.TITLE = title

    # Size limits: comfortable windows but with a cap, so they do not blow up.
    _W_MIN, _W_MAX = 560, 1100
    _H_MIN, _H_MAX = 220, 680

    def _run(self, args, capture, title=None):
        cmd = ["kdialog", "--title", title or self.TITLE] + args
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        # Strip only the trailing newline kdialog appends, never spaces/tabs:
        # a password may legitimately begin or end with whitespace, and a
        # single-line field can hold no newline of its own.
        out = res.stdout.rstrip("\r\n") if (capture and res.stdout is not None) else ""
        return res.returncode, out

    def _geom(self, lines, rows=0):
        """WxH geometry estimated from the content, with a cap: windows wide enough
        to avoid scroll bars on long labels."""
        longest = max([len(x) for x in lines] + [20])
        width = min(self._W_MAX, max(self._W_MIN, longest * 9 + 120))
        height = min(self._H_MAX, max(self._H_MIN, 150 + (len(lines) + rows) * 26))
        return ["--geometry", "%dx%d" % (width, height)]

    def info(self, text):
        self._run(self._geom(text.split("\n")) + ["--ok-label", "OK", "--msgbox", text], capture=False)

    def error(self, text):
        self._run(self._geom(text.split("\n")) + ["--ok-label", "OK", "--error", text], capture=False)

    def confirm(self, text):
        rc, _ = self._run(
            self._geom(text.split("\n")) + ["--yes-label", "Yes", "--no-label", "No", "--yesno", text],
            capture=False,
        )
        return rc == 0

    def choose(self, prompt, labels, preselect_index=None):
        if not labels:
            return None
        geom = self._geom(prompt.split("\n") + labels, rows=len(labels))
        args = geom + ["--ok-label", "OK", "--cancel-label", "Cancel", "--radiolist", prompt]
        for i, label in enumerate(labels):
            args += [str(i), label, "on" if i == preselect_index else "off"]
        rc, out = self._run(args, capture=True)
        if rc != 0 or out == "":
            return None
        try:
            idx = int(out)
        except ValueError:
            return None
        return idx if 0 <= idx < len(labels) else None

    def open_file(self, prompt, start_dir=None):
        # The file dialog shows no body text, so the prompt becomes the window
        # title: it is the only place the user sees WHAT to provide.
        start = start_dir or os.path.expanduser("~")
        rc, out = self._run(
            ["--getopenfilename", start, "*.hex *.json|Brave key (*.hex, *.json)"],
            capture=True, title=prompt,
        )
        if rc != 0 or not out:
            return None
        return out

    def open_dir(self, prompt, start_dir=None):
        # Same as open_file: the folder dialog has no body, so the prompt is the title.
        start = start_dir or os.path.expanduser("~")
        rc, out = self._run(["--getexistingdirectory", start], capture=True, title=prompt)
        if rc != 0 or not out:
            return None
        return out

    def password(self, prompt):
        rc, out = self._run(
            self._geom(prompt.split("\n")) + ["--ok-label", "OK", "--cancel-label", "Cancel",
                                              "--password", prompt],
            capture=True,
        )
        if rc != 0:
            return None
        return out

    def input_text(self, prompt, default=""):
        rc, out = self._run(
            self._geom(prompt.split("\n")) + ["--ok-label", "OK", "--cancel-label", "Cancel",
                                              "--inputbox", prompt, default],
            capture=True,
        )
        if rc != 0:
            return None
        return out
