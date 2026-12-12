"""Filesystem operations: safe copy, permissions, atomic swap, validation.

No knowledge of encryption here: only moving files safely and recoverably. See
convert.migrate_profile for the orchestration.
"""

import os
import shutil
import sqlite3
import time
import urllib.request
from pathlib import Path

from .errors import MigrateError

# Special Chromium profiles that are not migrated.
RESERVED_PROFILE_NAMES = {"System Profile", "Guest Profile"}


def validate_profile_name(name):
    """Reject names that would collapse the destination onto 'User Data' or escape
    its folder (empty, separators, '..', service profiles)."""
    if not name or "/" in name or "\\" in name:
        raise MigrateError("Invalid profile name: %r" % name)
    if name in (".", "..") or ".." in Path(name).parts:
        raise MigrateError("Invalid profile name: %r" % name)
    if name in RESERVED_PROFILE_NAMES:
        raise MigrateError("'%s' is not a migratable profile." % name)


def _ts():
    return time.strftime("%Y%m%d-%H%M%S")


def timestamped_sibling(base, tag):
    """Path ``<base>.<tag>-<ts>`` guaranteed not to exist, same parent as base."""
    base = Path(base)
    parent, name = base.parent, base.name
    for n in range(100):
        suffix = _ts() + ("" if n == 0 else "-%d" % n)
        cand = parent / ("%s.%s-%s" % (name, tag, suffix))
        if not cand.exists():
            return cand
    raise MigrateError("Cannot create a unique name next to %s" % base)


def normalize_perms(root):
    """Chromium-style permissions: folders 0700, files 0600. Skips symlinks
    (``follow_symlinks=False`` implied: does not touch any external targets)."""
    root = Path(root)
    if not os.path.islink(root):
        os.chmod(root, 0o700)
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, 0o700)
        for f in filenames:
            p = os.path.join(dirpath, f)
            if not os.path.islink(p):
                os.chmod(p, 0o600)


def copytree_filtered(src, dst, skip_names):
    """copytree that skips files/folders whose name is in ``skip_names``.
    The 0777 permissions inherited from ntfs-3g are fixed afterwards with
    normalize_perms."""
    def _ignore(_dirpath, names):
        return [n for n in names if n in skip_names]

    shutil.copytree(src, dst, ignore=_ignore)


def atomic_swap(dst_profile, incoming, dest_ud):
    """Set the current profile aside and install ``incoming`` in its place.

    Returns the backup path. The two ``rename`` calls are atomic because
    everything is on the same filesystem (under ``~/.config``). If the second
    fails, the original is restored.
    """
    dst_profile, incoming, dest_ud = Path(dst_profile), Path(incoming), Path(dest_ud)
    backup_root = timestamped_sibling(dest_ud, "bak")  # e.g. .../Brave-Origin.bak-<ts>
    backup_root.mkdir(parents=False)
    backup_profile = backup_root / dst_profile.name
    os.rename(dst_profile, backup_profile)
    try:
        os.rename(incoming, dst_profile)
    except Exception:
        os.rename(backup_profile, dst_profile)  # go back to the starting state
        raise
    return backup_profile


def find_leftovers(dest_ud):
    """Leftovers of interrupted migrations: (incoming in the profile, backup next to it)."""
    dest_ud = Path(dest_ud)
    incoming = sorted(dest_ud.glob("*.incoming-*"))
    backups = sorted(dest_ud.parent.glob(dest_ud.name + ".bak-*"))
    return incoming, backups


def connect_ro(path):
    """Open a SQLite DB read-only and immutable: safe even on a ro mount (SQLite
    does not try to create -wal/-journal files)."""
    uri = "file:" + urllib.request.pathname2url(str(path)) + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)
