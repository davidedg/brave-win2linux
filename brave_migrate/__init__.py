"""Brave profile migrator from Windows to Brave Origin (Linux).

Support package. Run it as ``python3 -m brave_migrate``.
Runs AS THE USER (not root): it needs the user's keyring (KWallet or Secret Service) over D-Bus to
re-encrypt cookies and passwords into Brave Origin's format.

Layers:
- ``core`` : pure logic (no KDE/Qt imports), raises MigrateError instead of exiting.
- ``ui``   : interfaces (env-var CLI plus a kdialog guided wizard; PySide6 later).
"""

__all__ = []
