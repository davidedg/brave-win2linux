"""Create and register a Brave Origin destination profile (offline, Brave closed).

From the Chromium/brave-core research: Brave accepts a Local State edited from
outside (invalid keys are skipped and kept, missing fields are completed). To make
a new profile appear and open, two changes to Local State are enough:
  - profile.info_cache[<dir>] = {"name": ..., "is_using_default_name": false};
  - <dir> appended to profile.profiles_order -- MANDATORY: if the dir is absent
    from the order, Brave treats the order as invalid and reorders every profile.
The displayed name comes from Local State, not from the folder name nor from the
profile's Preferences; we still rewrite Preferences profile.name so it does not
stay inconsistent with the entry.

Local State is written atomically (backup, then a temp file + os.replace): a
corrupt Local State makes Chromium reset it and lose every profile, so it is never
edited as text. This module only reads/writes JSON under the Linux config dir; no
encryption, KWallet or Qt imports.
"""

import json
import os
import re
import shutil
from pathlib import Path

from . import fsutil
from .errors import MigrateError
from .logutil import warn

_PROFILE_N = re.compile(r"^Profile (\d+)$")


def _write_json_atomic(path, data):
    """Write ``data`` as JSON to ``path`` without ever leaving it half-written:
    a temp file in the same folder (mode 0600), fsync, then os.replace."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp-%d" % os.getpid())
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def set_profile_name(preferences_path, name, using_default_name=False):
    """Rewrite profile.name / profile.using_default_name in a profile's
    Preferences, so the shown name stays consistent with the Local State entry
    (the Windows copy carries the Windows name otherwise). Cosmetic: tolerant if
    Preferences is missing or unreadable."""
    preferences_path = Path(preferences_path)
    try:
        with open(preferences_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        warn("  could not set the profile name (%s): leaving it as is." % e)
        return
    prof = data.get("profile")
    if not isinstance(prof, dict):
        prof = {}
        data["profile"] = prof
    prof["name"] = name
    prof["using_default_name"] = bool(using_default_name)
    _write_json_atomic(preferences_path, data)


def is_valid_dirname(name):
    """Mirror Chromium's IsValidProfileDirectoryName: one path component, no '..'
    or separators, encodable as UTF-8, and not a reserved service profile."""
    if not name or name in (".", ".."):
        return False
    if "/" in name or "\\" in name or "\x00" in name:
        return False
    if name in fsutil.RESERVED_PROFILE_NAMES:
        return False
    try:
        name.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _taken_names(dest_ud):
    """Names already in use under User Data, lower-cased: Local State info_cache
    keys plus every on-disk entry (the folder holds more than profiles -- Safe
    Browsing, Crash Reports, extension ids...). A new folder must avoid them all."""
    dest_ud = Path(dest_ud)
    taken = set()
    try:
        with open(dest_ud / "Local State", encoding="utf-8") as f:
            ic = ((json.load(f).get("profile") or {}).get("info_cache") or {})
        taken.update(str(k).lower() for k in ic)
    except (OSError, ValueError):
        pass
    try:
        taken.update(p.name.lower() for p in dest_ud.iterdir())
    except OSError:
        pass
    return taken


def choose_dest_dirname(dest_ud, preferred=None):
    """Folder name for a new profile: the preferred one (e.g. the Windows folder)
    if valid and free, else the first free 'Profile N'. 'Free' = not an info_cache
    key and no file/folder of that name (case-insensitive) under User Data."""
    taken = _taken_names(dest_ud)
    if preferred and is_valid_dirname(preferred) and preferred.lower() not in taken:
        return preferred
    n = 1
    while True:
        cand = "Profile %d" % n
        if cand.lower() not in taken:
            return cand
        n += 1


def register_profile(dest_ud, dir_name, display_name):
    """Register a new profile in Local State so Brave shows and opens it: set its
    info_cache entry and append it to profiles_order. Backs Local State up first,
    then writes atomically. Returns the backup path.

    Raises MigrateError if Local State is missing or malformed: without a valid
    one we must not register (and must not create a Local State from scratch)."""
    dest_ud = Path(dest_ud)
    ls_path = dest_ud / "Local State"
    try:
        with open(ls_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise MigrateError("Cannot read Local State to register the profile (%s)." % e)
    if not isinstance(data, dict):
        raise MigrateError("Local State has an unexpected format; not registering the profile.")

    backup = fsutil.timestamped_sibling(ls_path, "bak")  # e.g. 'Local State.bak-<ts>'
    shutil.copy2(ls_path, backup)

    prof = data.setdefault("profile", {})
    if not isinstance(prof, dict):
        raise MigrateError("Local State 'profile' has an unexpected format; not registering.")
    ic = prof.setdefault("info_cache", {})
    if not isinstance(ic, dict):
        raise MigrateError("Local State 'info_cache' has an unexpected format; not registering.")

    entry = ic.get(dir_name)
    entry = entry if isinstance(entry, dict) else {}
    entry["name"] = display_name
    entry["is_using_default_name"] = False
    ic[dir_name] = entry

    order = prof.get("profiles_order")
    if not isinstance(order, list):
        order = list(ic.keys())  # absent/invalid: rebuild a sane order (new dir included)
    if dir_name not in order:
        order.append(dir_name)
    prof["profiles_order"] = order

    m = _PROFILE_N.match(dir_name)
    if m:  # keep the 'Add profile' counter ahead of our 'Profile N'
        cur = prof.get("profiles_created")
        prof["profiles_created"] = max(cur if isinstance(cur, int) else 0, int(m.group(1)) + 1)

    _write_json_atomic(ls_path, data)
    return backup
