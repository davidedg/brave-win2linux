"""Minimal contract between the guided wizard and the concrete interface.

The wizard (wizard.py) talks only through these methods, without knowing whether
kdialog, PySide6 or a test frontend is behind them. This keeps the flow logic
testable in cold blood (a scripted frontend answers in the user's place) and the
graphical interface replaceable without touching the flow.

Conventions: a method that asks for a choice returns None if the user
cancels/closes; confirm() returns a bool.
"""


class Frontend:
    def info(self, text):
        """Informational message with only 'OK'."""
        raise NotImplementedError

    def error(self, text):
        """Error message."""
        raise NotImplementedError

    def confirm(self, text):
        """Yes/no question. Returns True for yes, False for no or closing."""
        raise NotImplementedError

    def choose(self, prompt, labels, preselect_index=None):
        """Single choice from a list of labels.

        ``preselect_index`` is the proposed item (e.g. the best match). Returns
        the chosen index, or None if the user cancels.
        """
        raise NotImplementedError

    def open_file(self, prompt, start_dir=None):
        """File picker. Returns the chosen path, or None if cancelled."""
        raise NotImplementedError

    def open_dir(self, prompt, start_dir=None):
        """Folder picker. Returns the chosen path, or None if cancelled.

        Used to point to a source by hand (e.g. a local copy of 'User Data' or of
        a profile) when it is not on a detected partition."""
        raise NotImplementedError

    def password(self, prompt):
        """Password request (no echo). Returns the string, or None.

        Used by the offline path (phase 4): the Windows password stays only in
        memory, it is never saved or shown.
        """
        raise NotImplementedError

    def input_text(self, prompt, default=""):
        """Free-text entry (e.g. the name of a new profile), pre-filled with
        ``default``. Returns the string, or None if cancelled."""
        raise NotImplementedError
